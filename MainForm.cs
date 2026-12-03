using System.Globalization;
using System.Reflection;
using ETDucky.NetPath.Models;
using ETDucky.NetPath.Services;

namespace ETDucky.NetPath;

/// <summary>
/// NetPath shell. Five tabs:
///   Record    — process filter + Start/Stop + live event counter
///   Stories   — per-destination grid; double-click for full step list
///   Auth      — Kerberos/NTLM/LDAP/AAD failure rows
///   Firewall  — WFP drops with the rule that fired
///   Recommend — escalation hints when ETW visibility ends at TLS
///   Help      — primer
///
/// Designer-free; the whole UI is built in code so the file is the
/// single source of truth.
/// </summary>
public sealed class MainForm : Form
{
    // ── Capture state ─────────────────────────────────────────────────
    private CaptureSession?  _session;
    private NetworkCapture?  _capture;
    private Task?            _captureTask;
    private CaptureSummary?  _summary;

    // ── Record tab ────────────────────────────────────────────────────
    private TextBox  _processFilter = null!;
    private TextBox  _description   = null!;
    private Button   _startButton   = null!;
    private Button   _stopButton    = null!;
    private Label    _statusLabel   = null!;
    private Label    _eventsLabel   = null!;
    private System.Windows.Forms.Timer _statsTimer = null!;

    // ── Stories tab ───────────────────────────────────────────────────
    private DataGridView _storiesGrid = null!;
    private Button       _saveBtn     = null!;

    // ── Auth tab ──────────────────────────────────────────────────────
    private DataGridView _authGrid = null!;

    // ── Firewall tab ──────────────────────────────────────────────────
    private DataGridView _wfpGrid = null!;

    // ── Recommend tab ─────────────────────────────────────────────────
    private FlowLayoutPanel _recommendPanel = null!;

    public MainForm()
    {
        Text          = "ET Ducky NetPath";
        Size          = new Size(1320, 820);
        MinimumSize   = new Size(1000, 600);
        StartPosition = FormStartPosition.CenterScreen;
        Icon          = LoadEmbeddedIcon() ?? Icon;

        var tabs = new TabControl { Dock = DockStyle.Fill };
        tabs.TabPages.Add(BuildRecordTab());
        tabs.TabPages.Add(BuildStoriesTab());
        tabs.TabPages.Add(BuildAuthTab());
        tabs.TabPages.Add(BuildFirewallTab());
        tabs.TabPages.Add(BuildRecommendTab());
        tabs.TabPages.Add(BuildHelpTab());
        Controls.Add(tabs);
    }

    // ── Tab builders ──────────────────────────────────────────────────

    private TabPage BuildRecordTab()
    {
        var page = new TabPage("Record");
        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 6,
            Padding = new Padding(16),
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 180));
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        for (int i = 0; i < 5; i++) layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

        layout.Controls.Add(LabelCell("Process filter (regex):"), 0, 0);
        _processFilter = new TextBox
        {
            Anchor = AnchorStyles.Left | AnchorStyles.Right,
            Margin = new Padding(0, 6, 0, 6),
            PlaceholderText = "e.g. outlook|teams|chrome  (blank or *  =  system-wide)",
        };
        layout.Controls.Add(_processFilter, 1, 0);

        layout.Controls.Add(LabelCell("Description (optional):"), 0, 1);
        _description = new TextBox
        {
            Anchor = AnchorStyles.Left | AnchorStyles.Right,
            Margin = new Padding(0, 6, 0, 6),
            PlaceholderText = "e.g. Outlook can't reach Exchange after VPN connect",
        };
        layout.Controls.Add(_description, 1, 1);

        var buttons = new FlowLayoutPanel
        {
            Dock = DockStyle.Top, AutoSize = true, Margin = new Padding(0, 16, 0, 0),
            FlowDirection = FlowDirection.LeftToRight,
        };
        _startButton = new Button { Text = "Start capture", Width = 140, Height = 32 };
        _startButton.Click += async (_, _) => await StartCapture();
        _stopButton  = new Button { Text = "Stop", Width = 100, Height = 32, Enabled = false };
        _stopButton.Click  += async (_, _) => await StopCapture();
        buttons.Controls.Add(_startButton);
        buttons.Controls.Add(_stopButton);
        layout.Controls.Add(buttons, 1, 2);

        _statusLabel = new Label
        {
            Text = "Idle. Click Start, reproduce the failure, click Stop.",
            Anchor = AnchorStyles.Left | AnchorStyles.Right,
            Margin = new Padding(0, 24, 0, 0),
            Font = new Font(SystemFonts.DefaultFont, FontStyle.Italic),
            ForeColor = SystemColors.GrayText,
        };
        layout.Controls.Add(_statusLabel, 1, 3);

        _eventsLabel = new Label { Anchor = AnchorStyles.Left | AnchorStyles.Right, Margin = new Padding(0, 4, 0, 0) };
        layout.Controls.Add(_eventsLabel, 1, 4);

        _statsTimer = new System.Windows.Forms.Timer { Interval = 500 };
        _statsTimer.Tick += (_, _) =>
        {
            if (_session is { IsRunning: true })
                _eventsLabel.Text = $"Captured {_session.EventsCaptured:N0} events over {_session.DurationSeconds:F1}s";
        };

        page.Controls.Add(layout);
        return page;
    }

    private TabPage BuildStoriesTab()
    {
        var page = new TabPage("Stories");

        // WinForms docking ordering: when a Dock=Top control is added
        // BEFORE a Dock=Fill control, the Fill control gets the entire
        // client area and the Top control overlays on it, clipping the
        // grid's column-header row. The fix is to add the Fill-docked
        // grid FIRST so it claims the full area, then add the docked
        // toolbar so it carves out the top edge and shrinks the grid
        // appropriately.
        _storiesGrid = NewGrid();
        _storiesGrid.Columns.Add(NewTextCol("Process",  "Process",          150));
        _storiesGrid.Columns.Add(NewTextCol("Dest",     "Destination",      280, fill: true));
        _storiesGrid.Columns.Add(NewTextCol("Outcome",  "Outcome",          90));
        _storiesGrid.Columns.Add(NewTextCol("Steps",    "Steps",            60));
        _storiesGrid.Columns.Add(NewTextCol("Verdicts", "Verdicts",         70));
        _storiesGrid.Columns.Add(NewTextCol("Summary",  "Top verdict",      360));
        _storiesGrid.CellMouseDoubleClick += (_, args) =>
        {
            if (args.RowIndex < 0 || _summary is null) return;
            if (args.RowIndex >= _summary.Stories.Count) return;
            ShowStoryDetail(_summary.Stories[args.RowIndex]);
        };
        page.Controls.Add(_storiesGrid);

        var toolbar = new FlowLayoutPanel
        {
            Dock = DockStyle.Top, Height = 40, Padding = new Padding(8, 8, 8, 4),
            FlowDirection = FlowDirection.LeftToRight,
        };
        _saveBtn = new Button { Text = "Save report...", Width = 130, Height = 26 };
        _saveBtn.Click += (_, _) => SaveReport();
        toolbar.Controls.Add(_saveBtn);
        toolbar.Controls.Add(new Label
        {
            Text = "  Double-click a row to see the full chronological step list and any diagnoses.",
            AutoSize = true, Margin = new Padding(12, 6, 0, 0),
            ForeColor = SystemColors.GrayText,
        });
        page.Controls.Add(toolbar);

        return page;
    }

    private TabPage BuildAuthTab()
    {
        var page = new TabPage("Auth failures");
        _authGrid = NewGrid();
        _authGrid.Columns.Add(NewTextCol("Time",     "Time",                160));
        _authGrid.Columns.Add(NewTextCol("Process",  "PID",                 60));
        _authGrid.Columns.Add(NewTextCol("Protocol", "Protocol",            100));
        _authGrid.Columns.Add(NewTextCol("Target",   "Target",              320, fill: true));
        _authGrid.Columns.Add(NewTextCol("Result",   "Result",              140));
        _authGrid.Columns.Add(NewTextCol("Description","Description",       400));
        page.Controls.Add(_authGrid);
        return page;
    }

    private TabPage BuildFirewallTab()
    {
        var page = new TabPage("Firewall drops");
        _wfpGrid = NewGrid();
        _wfpGrid.Columns.Add(NewTextCol("Time",     "Time",                  160));
        _wfpGrid.Columns.Add(NewTextCol("Process",  "PID",                   60));
        _wfpGrid.Columns.Add(NewTextCol("Remote",   "Remote address:port",   200));
        _wfpGrid.Columns.Add(NewTextCol("Proto",    "Proto",                 70));
        _wfpGrid.Columns.Add(NewTextCol("Filter",   "Filter / rule",         300, fill: true));
        _wfpGrid.Columns.Add(NewTextCol("Layer",    "Layer",                 220));
        page.Controls.Add(_wfpGrid);
        return page;
    }

    private TabPage BuildRecommendTab()
    {
        var page = new TabPage("Recommend");

        // See BuildStoriesTab — Fill-docked content added first, then the
        // Top-docked header, so the header carves out its strip rather
        // than overlaying on the panel.
        _recommendPanel = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown,
            WrapContents = false, AutoScroll = true, Padding = new Padding(16, 8, 16, 16),
        };
        _recommendPanel.Resize += (_, _) =>
        {
            foreach (Control c in _recommendPanel.Controls)
                c.Width = _recommendPanel.ClientSize.Width - 32;
        };
        page.Controls.Add(_recommendPanel);

        var header = new Label
        {
            Dock = DockStyle.Top, Height = 56, Padding = new Padding(16, 12, 16, 12),
            Text = "ETW visibility gaps — for processes whose HTTP stack is " +
                   "outside Windows (Chromium, Firefox, Java, Python, etc.), the " +
                   "tool recommends the right next-cheapest method to continue " +
                   "the investigation.",
            ForeColor = SystemColors.GrayText,
        };
        page.Controls.Add(header);
        return page;
    }

    private static TabPage BuildHelpTab()
    {
        var page = new TabPage("Help");
        var tb = new TextBox
        {
            Dock = DockStyle.Fill, Multiline = true, ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            Font = new Font("Consolas", 9.5f), Text = HelpText.Get(),
        };
        page.Controls.Add(tb);
        return page;
    }

    // ── Capture lifecycle ─────────────────────────────────────────────

    private async Task StartCapture()
    {
        try
        {
            _startButton.Enabled = false;
            _stopButton.Enabled  = false;
            _statusLabel.Text    = "Starting ETW sessions (kernel + user-mode)...";
            _statusLabel.ForeColor = SystemColors.GrayText;
            Application.DoEvents();

            var tracker = new ProcessTracker(_processFilter.Text);
            _session    = new CaptureSession(_processFilter.Text, _description.Text);
            _capture    = new NetworkCapture(tracker, _session);

            _captureTask = Task.Run(() =>
            {
                try { _capture.Start(); }
                catch { /* surfaced via status on Stop */ }
            });

            _statusLabel.Text = "Capturing. Reproduce the failure now, then click Stop.";
            _statusLabel.ForeColor = Color.DarkGreen;
            _stopButton.Enabled = true;
            _statsTimer.Start();
        }
        catch (Exception ex)
        {
            _statusLabel.Text = "Could not start: " + ex.Message;
            _statusLabel.ForeColor = Color.Firebrick;
            _startButton.Enabled = true;
        }
    }

    private async Task StopCapture()
    {
        if (_session is null || _capture is null) return;
        _stopButton.Enabled = false;
        _statsTimer.Stop();
        _statusLabel.Text = "Stopping ETW sessions and analysing...";
        _statusLabel.ForeColor = SystemColors.GrayText;

        await Task.Run(() =>
        {
            _capture.Stop();
            _capture.Dispose();
            _capture = null;
        });
        // Give the capture thread up to 3 s to finish. WaitAsync stops its
        // timer when the task completes; Task.WhenAny with Task.Delay left
        // the 3 s timer running. The task body catches everything, so only
        // the timeout can surface here.
        if (_captureTask is not null)
        {
            try { await _captureTask.WaitAsync(TimeSpan.FromSeconds(3)); }
            catch (TimeoutException) { /* carry on with what was recorded */ }
        }

        var tracker = new ProcessTracker(_session.ProcessFilterPattern);
        var drained = _session.Drain();
        var stories = ConnectionStoryBuilder.Build(drained, tracker);
        var diagnosed = DiagnosisEngine.Diagnose(stories);
        var hints = HttpStackDetector.DetectGaps(diagnosed);

        _summary = new CaptureSummary(
            CapturedUtc:     DateTime.UtcNow,
            DurationSeconds: _session.DurationSeconds,
            ProcessFilter:   _session.ProcessFilterPattern,
            Description:     string.IsNullOrWhiteSpace(_description.Text) ? null : _description.Text,
            EventsCaptured:  drained.Dns.Count + drained.Tcp.Count + drained.Tls.Count +
                             drained.Cert.Count + drained.Http.Count + drained.Aad.Count +
                             drained.Auth.Count + drained.Wfp.Count,
            Stories:         diagnosed,
            AuthFailures:    drained.Auth.Where(a => a.ResultCode != "0" && a.ResultCode != "")
                                          .OrderBy(a => a.TimestampUtc).ToList(),
            FirewallDrops:   drained.Wfp.OrderBy(w => w.TimestampUtc).ToList(),
            EscalationHints: hints,
            RawEvents:       drained);

        RenderResults(_summary);
        var failedCount = diagnosed.Count(s => s.Outcome == "Failed");
        _statusLabel.Text = $"Done. {_summary.EventsCaptured:N0} events analysed across " +
                            $"{diagnosed.Count} destination(s); {failedCount} failed.";
        _statusLabel.ForeColor = Color.DarkGreen;
        _startButton.Enabled = true;
        _session = null;
    }

    // ── Rendering ─────────────────────────────────────────────────────

    private void RenderResults(CaptureSummary s)
    {
        // Stories
        _storiesGrid.Rows.Clear();
        foreach (var st in s.Stories)
        {
            _storiesGrid.Rows.Add(
                st.ProcessName,
                string.IsNullOrEmpty(st.DestinationHostname) ? "(no host)" : st.DestinationHostname,
                st.Outcome,
                st.Steps.Count,
                st.Verdicts.Count,
                st.Verdicts.Count == 0 ? "" : st.Verdicts[0].Title);
        }

        // Auth failures
        _authGrid.Rows.Clear();
        foreach (var a in s.AuthFailures)
            _authGrid.Rows.Add(a.TimestampUtc.ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture),
                a.ProcessId, a.Protocol, a.Target, a.ResultCode, a.ResultDescription ?? "");

        // Firewall drops
        _wfpGrid.Rows.Clear();
        foreach (var w in s.FirewallDrops)
            _wfpGrid.Rows.Add(w.TimestampUtc.ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture),
                w.ProcessId, $"{w.RemoteAddress}:{w.RemotePort}", w.Protocol, w.FilterName, w.LayerName ?? "");

        // Escalation hints
        _recommendPanel.Controls.Clear();
        if (s.EscalationHints.Count == 0)
        {
            _recommendPanel.Controls.Add(new Label
            {
                Text = "No visibility gaps detected. Either every captured process " +
                       "had its HTTP layer visible to ETW (native apps using WinHTTP " +
                       "or WinINet), or no destinations reached the TLS step where " +
                       "the gap would matter.",
                AutoSize = true, ForeColor = SystemColors.GrayText, Padding = new Padding(4),
            });
        }
        else
        {
            foreach (var h in s.EscalationHints)
                _recommendPanel.Controls.Add(BuildHintCard(h));
        }
    }

    private void ShowStoryDetail(ConnectionStory st)
    {
        using var dlg = new Form
        {
            Text = $"{st.ProcessName} → {st.DestinationHostname}",
            Size = new Size(1000, 700),
            StartPosition = FormStartPosition.CenterParent,
            Icon = Icon, ShowInTaskbar = false,
        };

        var split = new SplitContainer
        {
            Dock = DockStyle.Fill, Orientation = Orientation.Horizontal,
            SplitterDistance = 220,
        };

        // Top — verdicts
        var verdictsPanel = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown,
            WrapContents = false, AutoScroll = true, Padding = new Padding(8),
        };
        if (st.Verdicts.Count == 0)
        {
            verdictsPanel.Controls.Add(new Label
            {
                Text = "No diagnosis rules matched. Read the step list below to form your own diagnosis.",
                AutoSize = true, ForeColor = SystemColors.GrayText, Padding = new Padding(4),
            });
        }
        else
        {
            foreach (var v in st.Verdicts) verdictsPanel.Controls.Add(BuildVerdictCard(v));
        }
        split.Panel1.Controls.Add(verdictsPanel);

        // Bottom — steps
        var stepsGrid = NewGrid();
        stepsGrid.Columns.Add(NewTextCol("Time",    "Time",     130));
        stepsGrid.Columns.Add(NewTextCol("Source",  "Source",   110));
        stepsGrid.Columns.Add(NewTextCol("Kind",    "Kind",     130));
        stepsGrid.Columns.Add(NewTextCol("Detail",  "Detail",   420, fill: true));
        stepsGrid.Columns.Add(NewTextCol("Outcome", "Outcome",  80));
        stepsGrid.Columns.Add(NewTextCol("Dur",     "Dur (μs)", 90));
        foreach (var sp in st.Steps)
            stepsGrid.Rows.Add(sp.TimestampUtc.ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture),
                sp.Source, sp.StepKind, sp.Detail, sp.Outcome,
                sp.DurationMicroseconds > 0 ? sp.DurationMicroseconds.ToString(CultureInfo.InvariantCulture) : "");
        split.Panel2.Controls.Add(stepsGrid);

        dlg.Controls.Add(split);
        dlg.ShowDialog(this);
    }

    private static Panel BuildVerdictCard(DiagnosisVerdict v)
    {
        var card = new Panel
        {
            BorderStyle = BorderStyle.FixedSingle, Margin = new Padding(0, 0, 0, 8),
            AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(10),
            BackColor = v.Severity switch
            {
                DiagnosisSeverity.Critical => Color.FromArgb(255, 240, 240),
                DiagnosisSeverity.Problem  => Color.FromArgb(255, 248, 230),
                DiagnosisSeverity.Hint     => Color.FromArgb(240, 248, 255),
                _                          => Color.WhiteSmoke,
            },
        };
        var stack = new FlowLayoutPanel
        {
            FlowDirection = FlowDirection.TopDown, AutoSize = true,
            WrapContents = false, Dock = DockStyle.Fill,
        };
        stack.Controls.Add(new Label
        {
            Text = $"[{v.Severity}] {v.Title}", AutoSize = true,
            Font = new Font(SystemFonts.DefaultFont, FontStyle.Bold),
            Padding = new Padding(0, 0, 0, 4),
        });
        stack.Controls.Add(new Label
        {
            Text = v.Explanation, AutoSize = true,
            MaximumSize = new Size(900, 0),
        });
        if (!string.IsNullOrEmpty(v.Suggestion))
        {
            stack.Controls.Add(new Label
            {
                Text = "→ " + v.Suggestion, AutoSize = true,
                MaximumSize = new Size(900, 0),
                ForeColor = Color.DarkBlue, Padding = new Padding(0, 6, 0, 0),
            });
        }
        card.Controls.Add(stack);
        return card;
    }

    private static Panel BuildHintCard(EscalationHint h)
    {
        var card = new Panel
        {
            BorderStyle = BorderStyle.FixedSingle, Margin = new Padding(0, 0, 0, 12),
            AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(12), BackColor = Color.WhiteSmoke,
        };
        var stack = new FlowLayoutPanel
        {
            FlowDirection = FlowDirection.TopDown, AutoSize = true,
            WrapContents = false, Dock = DockStyle.Fill,
        };
        stack.Controls.Add(new Label
        {
            Text = $"{h.ProcessName}  —  {h.DetectedStack}",
            AutoSize = true,
            Font = new Font(SystemFonts.DefaultFont, FontStyle.Bold),
            Padding = new Padding(0, 0, 0, 6),
        });
        stack.Controls.Add(new Label
        {
            Text = h.Reason, AutoSize = true,
            MaximumSize = new Size(960, 0),
            Padding = new Padding(0, 0, 0, 6),
        });
        stack.Controls.Add(new Label
        {
            Text = "Recommended next step: " + h.RecommendedTool,
            AutoSize = true,
            Font = new Font(SystemFonts.DefaultFont, FontStyle.Bold),
            ForeColor = Color.DarkGreen, Padding = new Padding(0, 4, 0, 4),
        });
        var box = new TextBox
        {
            Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.None,
            Font = new Font("Consolas", 9.25f), Text = h.Instructions,
            Width = 960, Height = MeasureMultilineHeight(h.Instructions),
            Margin = new Padding(0, 4, 0, 0),
        };
        stack.Controls.Add(box);
        var copy = new Button { Text = "Copy instructions", Width = 140, Height = 26, Margin = new Padding(0, 6, 0, 0) };
        copy.Click += (_, _) => { try { Clipboard.SetText(h.Instructions); } catch { } };
        stack.Controls.Add(copy);
        card.Controls.Add(stack);
        return card;
    }

    private void SaveReport()
    {
        if (_summary is null)
        {
            MessageBox.Show(this, "Run a capture first.", "Nothing to save",
                MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }
        using var dlg = new SaveFileDialog
        {
            Filter = "NetPath report (*.json)|*.json|All files (*.*)|*.*",
            FileName = $"netpath_{DateTime.Now:yyyyMMdd_HHmmss}.json",
            DefaultExt = "json",
        };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;
        try
        {
            ResultExporter.Save(_summary, dlg.FileName);
            _statusLabel.Text = "Report saved: " + dlg.FileName;
            _statusLabel.ForeColor = Color.DarkGreen;
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, "Save failed: " + ex.Message, "Error",
                MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    // ── Generic grid helpers (same style as AvProfiler) ───────────────

    private static Label LabelCell(string text) => new Label
    {
        Text = text, Anchor = AnchorStyles.Left | AnchorStyles.Right,
        TextAlign = ContentAlignment.MiddleLeft, Margin = new Padding(0, 6, 8, 6),
    };

    private static DataGridView NewGrid() => new DataGridView
    {
        Dock = DockStyle.Fill, ReadOnly = true,
        AllowUserToAddRows = false, AllowUserToDeleteRows = false,
        AllowUserToResizeRows = false, RowHeadersVisible = false,
        SelectionMode = DataGridViewSelectionMode.FullRowSelect, MultiSelect = false,
        AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None,
        ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.AutoSize,
        BackgroundColor = SystemColors.Window, BorderStyle = BorderStyle.FixedSingle,
    };

    private static DataGridViewTextBoxColumn NewTextCol(string name, string header, int width, bool fill = false)
        => new DataGridViewTextBoxColumn
        {
            Name = name, HeaderText = header, Width = width,
            AutoSizeMode = fill ? DataGridViewAutoSizeColumnMode.Fill : DataGridViewAutoSizeColumnMode.None,
            DefaultCellStyle = new DataGridViewCellStyle { WrapMode = DataGridViewTriState.False },
        };

    private static int MeasureMultilineHeight(string text)
    {
        var lines = text.Split('\n').Length;
        return Math.Min(600, 24 + lines * 16);
    }

    private static Icon? LoadEmbeddedIcon()
    {
        try
        {
            var asm = Assembly.GetExecutingAssembly();
            using var s = asm.GetManifestResourceStream(asm.GetName().Name + ".app.ico");
            return s is null ? null : new Icon(s);
        }
        catch { return null; }
    }
}
