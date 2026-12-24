using System.Runtime.InteropServices;

namespace CheckProxy.Core;

/// <summary>
/// Minimal native Windows Service Control Manager (SCM) host using advapi32.dll.
/// Allows CheckProxy to run as a genuine Windows Service without extra NuGet dependencies.
/// </summary>
public static class WindowsServiceHost
{
    private const int SERVICE_WIN32_OWN_PROCESS = 0x00000010;
    private const int SERVICE_STOPPED = 0x00000001;
    private const int SERVICE_START_PENDING = 0x00000002;
    private const int SERVICE_STOP_PENDING = 0x00000003;
    private const int SERVICE_RUNNING = 0x00000004;

    private const int SERVICE_ACCEPT_STOP = 0x00000001;
    private const int SERVICE_ACCEPT_SHUTDOWN = 0x00000004;

    private const int SERVICE_CONTROL_STOP = 0x00000001;
    private const int SERVICE_CONTROL_SHUTDOWN = 0x00000005;
    private const int SERVICE_CONTROL_INTERROGATE = 0x00000004;

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS
    {
        public int dwServiceType;
        public int dwCurrentState;
        public int dwControlsAccepted;
        public int dwWin32ExitCode;
        public int dwServiceSpecificExitCode;
        public int dwCheckPoint;
        public int dwWaitHint;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SERVICE_TABLE_ENTRY
    {
        public string lpServiceName;
        public ServiceMainProc lpServiceProc;
    }

    private delegate void ServiceMainProc(int argc, IntPtr argv);
    private delegate int ServiceCtrlHandlerEx(int dwControl, int dwEventType, IntPtr lpEventData, IntPtr lpContext);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool StartServiceCtrlDispatcherW(SERVICE_TABLE_ENTRY[] lpServiceStartTable);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr RegisterServiceCtrlHandlerExW(string lpServiceName, ServiceCtrlHandlerEx lpHandlerProc, IntPtr lpContext);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetServiceStatus(IntPtr hServiceStatus, ref SERVICE_STATUS lpServiceStatus);

    private static IntPtr _statusHandle;
    private static SERVICE_STATUS _status;
    private static CancellationTokenSource? _cts;
    private static ServiceCtrlHandlerEx? _ctrlHandlerDelegate;
    private static ServiceMainProc? _serviceMainDelegate;

    public static bool Run(string serviceName, Func<CancellationToken, Task> runAsync)
    {
        if (!OperatingSystem.IsWindows()) return false;

        _cts = new CancellationTokenSource();

        _ctrlHandlerDelegate = (control, _, _, _) =>
        {
            switch (control)
            {
                case SERVICE_CONTROL_STOP:
                case SERVICE_CONTROL_SHUTDOWN:
                    ReportStatus(SERVICE_STOP_PENDING, 0, 10000);
                    _cts?.Cancel();
                    return 0;
                case SERVICE_CONTROL_INTERROGATE:
                    SetServiceStatus(_statusHandle, ref _status);
                    return 0;
                default:
                    return 0;
            }
        };

        _serviceMainDelegate = (_, _) =>
        {
            _statusHandle = RegisterServiceCtrlHandlerExW(serviceName, _ctrlHandlerDelegate!, IntPtr.Zero);
            if (_statusHandle == IntPtr.Zero) return;

            _status = new SERVICE_STATUS
            {
                dwServiceType = SERVICE_WIN32_OWN_PROCESS,
                dwCurrentState = SERVICE_START_PENDING,
                dwControlsAccepted = 0,
                dwWin32ExitCode = 0,
                dwCheckPoint = 1,
                dwWaitHint = 5000
            };
            SetServiceStatus(_statusHandle, ref _status);

            try
            {
                Directory.SetCurrentDirectory(AppContext.BaseDirectory);
                ReportStatus(SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN, 0);
                runAsync(_cts.Token).GetAwaiter().GetResult();
            }
            catch (OperationCanceledException)
            {
            }
            catch
            {
                _status.dwWin32ExitCode = 1;
            }
            finally
            {
                ReportStatus(SERVICE_STOPPED, 0, 0);
            }
        };

        var table = new[]
        {
            new SERVICE_TABLE_ENTRY { lpServiceName = serviceName, lpServiceProc = _serviceMainDelegate },
            new SERVICE_TABLE_ENTRY { lpServiceName = null!, lpServiceProc = null! }
        };

        return StartServiceCtrlDispatcherW(table);
    }

    private static void ReportStatus(int state, int acceptedControls, int waitHint)
    {
        if (_statusHandle == IntPtr.Zero) return;
        _status.dwCurrentState = state;
        _status.dwControlsAccepted = acceptedControls;
        _status.dwWaitHint = waitHint;
        _status.dwCheckPoint = (state == SERVICE_RUNNING || state == SERVICE_STOPPED) ? 0 : _status.dwCheckPoint + 1;
        SetServiceStatus(_statusHandle, ref _status);
    }
}
