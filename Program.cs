using System;
using System.Windows.Forms;

namespace ETDucky.NetPath;

/// <summary>
/// WinForms entry point. The app.manifest requests administrator
/// elevation (one UAC prompt at launch) so by the time MainForm
/// constructs we already have the rights for both kernel ETW
/// (TraceEventSession) and the user-mode network providers.
/// </summary>
internal static class Program
{
    [STAThread]
    static void Main()
    {
        ApplicationConfiguration.Initialize();
        Application.Run(new MainForm());
    }
}
