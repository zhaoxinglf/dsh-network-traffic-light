using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Drawing.Text;
using System.Globalization;
using System.IO;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;

[assembly: AssemblyTitle("DeepSeek Harness Network Traffic Light")]
[assembly: AssemblyDescription("Network status traffic light overlaid on the Windows taskbar")]
[assembly: AssemblyProduct("DeepSeek Harness Network Traffic Light")]
[assembly: AssemblyVersion("1.6.0.0")]
[assembly: AssemblyFileVersion("1.6.0.0")]

internal static class NativeMethods
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct RECT
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct MONITORINFO
    {
        public int cbSize;
        public RECT rcMonitor;
        public RECT rcWork;
        public uint dwFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct POINT
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct SIZE
    {
        public int CX;
        public int CY;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal struct BLENDFUNCTION
    {
        public byte BlendOp;
        public byte BlendFlags;
        public byte SourceConstantAlpha;
        public byte AlphaFormat;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct BITMAPINFOHEADER
    {
        public uint biSize;
        public int biWidth;
        public int biHeight;
        public ushort biPlanes;
        public ushort biBitCount;
        public uint biCompression;
        public uint biSizeImage;
        public int biXPelsPerMeter;
        public int biYPelsPerMeter;
        public uint biClrUsed;
        public uint biClrImportant;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct RGBQUAD
    {
        public byte rgbBlue;
        public byte rgbGreen;
        public byte rgbRed;
        public byte rgbReserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct BITMAPINFO
    {
        public BITMAPINFOHEADER bmiHeader;
        public RGBQUAD bmiColors;
    }

    internal delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    internal static readonly IntPtr HWND_TOPMOST = new IntPtr(-1);
    internal const int MONITOR_DEFAULTTONEAREST = 2;
    internal const uint ULW_ALPHA = 0x00000002;
    internal const uint SWP_NOSIZE = 0x0001;
    internal const uint SWP_NOMOVE = 0x0002;
    internal const uint SWP_NOACTIVATE = 0x0010;

    [DllImport("user32.dll")]
    internal static extern bool SetProcessDPIAware();

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    internal static extern IntPtr FindWindow(string className, string windowName);

    [DllImport("user32.dll")]
    internal static extern bool EnumChildWindows(IntPtr parent, EnumWindowsProc callback, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    internal static extern int GetClassName(IntPtr hWnd, StringBuilder className, int maxCount);

    [DllImport("user32.dll")]
    internal static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);

    [DllImport("user32.dll")]
    internal static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll")]
    internal static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    internal static extern IntPtr MonitorFromWindow(IntPtr hWnd, uint flags);

    [DllImport("user32.dll", CharSet = CharSet.Auto)]
    internal static extern bool GetMonitorInfo(IntPtr hMonitor, ref MONITORINFO info);

    [DllImport("user32.dll", SetLastError = true)]
    internal static extern bool SetWindowPos(IntPtr hWnd, IntPtr insertAfter, int x, int y, int width, int height, uint flags);

    [DllImport("user32.dll", SetLastError = true)]
    internal static extern bool UpdateLayeredWindow(
        IntPtr hWnd,
        IntPtr hdcDst,
        ref POINT destination,
        ref SIZE size,
        IntPtr hdcSrc,
        ref POINT source,
        uint colorKey,
        ref BLENDFUNCTION blend,
        uint flags);

    [DllImport("user32.dll")]
    internal static extern IntPtr GetDC(IntPtr hWnd);

    [DllImport("user32.dll")]
    internal static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

    [DllImport("gdi32.dll", SetLastError = true)]
    internal static extern IntPtr CreateDIBSection(IntPtr hdc, ref BITMAPINFO info, uint usage, out IntPtr bits, IntPtr section, uint offset);

    [DllImport("gdi32.dll")]
    internal static extern IntPtr CreateCompatibleDC(IntPtr hdc);

    [DllImport("gdi32.dll")]
    internal static extern IntPtr SelectObject(IntPtr hdc, IntPtr gdiObject);

    [DllImport("gdi32.dll")]
    internal static extern bool DeleteObject(IntPtr gdiObject);

    [DllImport("gdi32.dll")]
    internal static extern bool DeleteDC(IntPtr hdc);

    [DllImport("kernel32.dll", EntryPoint = "RtlMoveMemory")]
    internal static extern void CopyMemory(IntPtr destination, IntPtr source, UIntPtr length);

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern IntPtr OpenProcess(uint access, bool inheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool CloseHandle(IntPtr handle);
}

internal enum NetworkState
{
    Unknown = 0,
    Offline = 1,
    Congested = 2,
    Good = 3,
}

internal struct LatencySample
{
    public DateTime TimestampUtc;
    public int LatencyMs;
    public NetworkState State;
}

internal struct NetworkMetricSnapshot
{
    public bool RatesValid;
    public double UploadBytesPerSecond;
    public double DownloadBytesPerSecond;
    public bool ConnectionsValid;
    public int ConnectionCount;
}

internal sealed class NetworkMetricsSampler
{
    private long previousReceived;
    private long previousSent;
    private DateTime previousSampleUtc;
    private bool previousTotalsAvailable;

    public NetworkMetricSnapshot Snapshot { get; private set; }

    public void Sample()
    {
        DateTime now = DateTime.UtcNow;
        long received = 0;
        long sent = 0;
        bool totalsAvailable = false;

        try
        {
            NetworkInterface[] adapters = NetworkInterface.GetAllNetworkInterfaces();
            for (int index = 0; index < adapters.Length; index++)
            {
                NetworkInterface adapter = adapters[index];
                if (adapter.OperationalStatus != OperationalStatus.Up) continue;
                NetworkInterfaceType type = adapter.NetworkInterfaceType;
                if (type == NetworkInterfaceType.Loopback || type == NetworkInterfaceType.Tunnel) continue;
                try
                {
                    IPv4InterfaceStatistics statistics = adapter.GetIPv4Statistics();
                    received += statistics.BytesReceived;
                    sent += statistics.BytesSent;
                    totalsAvailable = true;
                }
                catch
                {
                }
            }
        }
        catch
        {
        }

        NetworkMetricSnapshot snapshot = new NetworkMetricSnapshot();
        if (totalsAvailable && previousTotalsAvailable)
        {
            double seconds = (now - previousSampleUtc).TotalSeconds;
            if (seconds > 0.2 && seconds <= 5.0)
            {
                long receivedDelta = received - previousReceived;
                long sentDelta = sent - previousSent;
                if (receivedDelta < 0) receivedDelta = 0;
                if (sentDelta < 0) sentDelta = 0;
                snapshot.DownloadBytesPerSecond = receivedDelta / seconds;
                snapshot.UploadBytesPerSecond = sentDelta / seconds;
                snapshot.RatesValid = true;
            }
        }

        previousReceived = received;
        previousSent = sent;
        previousSampleUtc = now;
        previousTotalsAvailable = totalsAvailable;

        try
        {
            TcpConnectionInformation[] connections = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections();
            int count = 0;
            for (int index = 0; index < connections.Length; index++)
            {
                if (connections[index].State != TcpState.TimeWait) count++;
            }
            snapshot.ConnectionCount = count;
            snapshot.ConnectionsValid = true;
        }
        catch
        {
            snapshot.ConnectionsValid = false;
        }

        Snapshot = snapshot;
    }
}

internal static class LayeredSurface
{
    public static void Update(IntPtr hwnd, Bitmap bitmap, int left, int top)
    {
        if (hwnd == IntPtr.Zero || bitmap == null) return;
        int width = bitmap.Width;
        int height = bitmap.Height;
        if (width <= 0 || height <= 0) return;

        IntPtr destinationDc = NativeMethods.GetDC(IntPtr.Zero);
        if (destinationDc == IntPtr.Zero) return;
        try
        {
            Rectangle area = new Rectangle(0, 0, width, height);
            BitmapData pixels = bitmap.LockBits(area, ImageLockMode.ReadOnly, PixelFormat.Format32bppPArgb);
            try
            {
                NativeMethods.BITMAPINFO info = new NativeMethods.BITMAPINFO();
                info.bmiHeader.biSize = (uint)Marshal.SizeOf(typeof(NativeMethods.BITMAPINFOHEADER));
                info.bmiHeader.biWidth = width;
                info.bmiHeader.biHeight = height;
                info.bmiHeader.biPlanes = 1;
                info.bmiHeader.biBitCount = 32;
                info.bmiHeader.biCompression = 0;

                IntPtr dibBits;
                IntPtr hBitmap = NativeMethods.CreateDIBSection(
                    IntPtr.Zero,
                    ref info,
                    0,
                    out dibBits,
                    IntPtr.Zero,
                    0);
                if (hBitmap == IntPtr.Zero || dibBits == IntPtr.Zero)
                {
                    Console.Error.WriteLine("taskbar helper: CreateDIBSection failed, error " + Marshal.GetLastWin32Error());
                    return;
                }
                try
                {
                    int sourceStride = pixels.Stride;
                    for (int y = 0; y < height; y++)
                    {
                        IntPtr source = IntPtr.Add(pixels.Scan0, y * sourceStride);
                        IntPtr target = IntPtr.Add(dibBits, (height - 1 - y) * width * 4);
                        NativeMethods.CopyMemory(target, source, (UIntPtr)(uint)(width * 4));
                    }

                    IntPtr memoryDc = NativeMethods.CreateCompatibleDC(IntPtr.Zero);
                    if (memoryDc == IntPtr.Zero)
                    {
                        Console.Error.WriteLine("taskbar helper: CreateCompatibleDC failed, error " + Marshal.GetLastWin32Error());
                        return;
                    }
                    IntPtr previousBitmap = NativeMethods.SelectObject(memoryDc, hBitmap);
                    try
                    {
                        NativeMethods.POINT destination = new NativeMethods.POINT();
                        destination.X = left;
                        destination.Y = top;
                        NativeMethods.SIZE size = new NativeMethods.SIZE();
                        size.CX = width;
                        size.CY = height;
                        NativeMethods.POINT sourcePoint = new NativeMethods.POINT();
                        sourcePoint.X = 0;
                        sourcePoint.Y = 0;
                        NativeMethods.BLENDFUNCTION blend = new NativeMethods.BLENDFUNCTION();
                        blend.BlendOp = 0;
                        blend.BlendFlags = 0;
                        blend.SourceConstantAlpha = 255;
                        blend.AlphaFormat = 1;
                        if (!NativeMethods.UpdateLayeredWindow(
                            hwnd,
                            destinationDc,
                            ref destination,
                            ref size,
                            memoryDc,
                            ref sourcePoint,
                            0,
                            ref blend,
                            NativeMethods.ULW_ALPHA))
                        {
                            Console.Error.WriteLine("taskbar helper: UpdateLayeredWindow failed, error " + Marshal.GetLastWin32Error());
                        }
                    }
                    finally
                    {
                        NativeMethods.SelectObject(memoryDc, previousBitmap);
                    }
                    NativeMethods.DeleteDC(memoryDc);
                }
                finally
                {
                    NativeMethods.DeleteObject(hBitmap);
                }
            }
            finally
            {
                bitmap.UnlockBits(pixels);
            }
        }
        finally
        {
            NativeMethods.ReleaseDC(IntPtr.Zero, destinationDc);
        }
    }
}

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        string statusFile = null;
        int parentPid = 0;
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == "-StatusFile" && i + 1 < args.Length)
            {
                statusFile = args[++i];
            }
            else if (args[i] == "-ParentPid" && i + 1 < args.Length)
            {
                int.TryParse(args[++i], out parentPid);
            }
        }
        if (string.IsNullOrEmpty(statusFile) || parentPid <= 0) return 2;

        try
        {
            NativeMethods.SetProcessDPIAware();
            using (TaskbarOverlayApplication application = new TaskbarOverlayApplication(statusFile, parentPid))
            {
                Application.Run(application);
            }
            return 0;
        }
        catch (Exception error)
        {
            try { Console.Error.WriteLine("taskbar helper failed: " + error.Message); } catch { }
            return 1;
        }
    }
}

internal sealed class TaskbarOverlayForm : Form
{
    private const int WS_EX_TRANSPARENT = 0x00000020;
    private const int WS_EX_TOOLWINDOW = 0x00000080;
    private const int WS_EX_LAYERED = 0x00080000;
    private const int WS_EX_NOACTIVATE = 0x08000000;

    private static readonly Color[] ActiveEdgeColors =
    {
        Color.FromArgb(255, 68, 78),
        Color.FromArgb(255, 184, 30),
        Color.FromArgb(40, 240, 124),
    };
    private static readonly Color[] ActiveCenterColors =
    {
        Color.FromArgb(255, 222, 224),
        Color.FromArgb(255, 241, 190),
        Color.FromArgb(204, 255, 224),
    };
    private static readonly Color[] InactiveTopColors =
    {
        Color.FromArgb(102, 41, 47),
        Color.FromArgb(103, 79, 26),
        Color.FromArgb(30, 79, 57),
    };
    private static readonly Color[] InactiveBottomColors =
    {
        Color.FromArgb(59, 22, 27),
        Color.FromArgb(57, 42, 12),
        Color.FromArgb(16, 43, 31),
    };

    private int activeLight = -1;
    private bool hasSurface;

    public TaskbarOverlayForm()
    {
        FormBorderStyle = FormBorderStyle.None;
        ShowInTaskbar = false;
        StartPosition = FormStartPosition.Manual;
        TopMost = true;
        AutoScaleMode = AutoScaleMode.None;
        ControlBox = false;
        MinimizeBox = false;
        MaximizeBox = false;
        Text = "DeepSeek Harness Network Traffic Light";
        SetStyle(
            ControlStyles.UserPaint
            | ControlStyles.AllPaintingInWmPaint
            | ControlStyles.OptimizedDoubleBuffer
            | ControlStyles.Opaque,
            true);
    }

    protected override bool ShowWithoutActivation
    {
        get { return true; }
    }

    protected override CreateParams CreateParams
    {
        get
        {
            CreateParams parameters = base.CreateParams;
            parameters.ExStyle |= WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_LAYERED | WS_EX_NOACTIVATE;
            return parameters;
        }
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        hasSurface = false;
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
    }

    protected override void OnPaint(PaintEventArgs e)
    {
    }

    public void Present(int active, Rectangle bounds, bool visible)
    {
        if (!visible)
        {
            if (Visible) Hide();
            return;
        }

        if (!IsHandleCreated)
        {
            CreateHandle();
        }

        bool changed = false;
        if (activeLight != active)
        {
            activeLight = active;
            changed = true;
        }
        if (Bounds != bounds)
        {
            Bounds = bounds;
            changed = true;
        }
        if (!Visible)
        {
            changed = true;
        }

        if (!hasSurface || changed)
        {
            if (!Visible)
            {
                Show();
            }
            RenderSurface();
        }
        else if (!Visible)
        {
            Show();
        }
    }

    private void RenderSurface()
    {
        if (!IsHandleCreated) return;
        int width = Width;
        int height = Height;
        if (width <= 0 || height <= 0) return;

        using (Bitmap bitmap = new Bitmap(width, height, PixelFormat.Format32bppPArgb))
        {
            using (Graphics graphics = Graphics.FromImage(bitmap))
            {
                graphics.Clear(Color.Transparent);
                graphics.SmoothingMode = SmoothingMode.AntiAlias;
                graphics.PixelOffsetMode = PixelOffsetMode.HighQuality;
                graphics.CompositingQuality = CompositingQuality.HighQuality;
                DrawPill(graphics, width, height);
            }

            LayeredSurface.Update(Handle, bitmap, Left, Top);
        }
        hasSurface = true;
    }

    private void DrawPill(Graphics graphics, int width, int height)
    {
        float radius = height / 2f;
        using (GraphicsPath pill = CreateRoundRect(0f, 0f, width, height, radius))
        {
            RectangleF bounds = new RectangleF(0f, 0f, width, height);
            using (LinearGradientBrush background = new LinearGradientBrush(
                bounds,
                Color.FromArgb(255, 22, 24, 28),
                Color.FromArgb(255, 2, 2, 3),
                90f))
            {
                graphics.FillPath(background, pill);
            }

            GraphicsState state = graphics.Save();
            graphics.SetClip(pill, CombineMode.Intersect);
            try
            {
                float diameter = height * (20f / 32f);
                float gap = height * (4f / 32f);
                float total = 3f * diameter + 2f * gap;
                float left = (width - total) / 2f;
                float centerY = height / 2f;
                float[] centers = new float[3];
                for (int index = 0; index < 3; index++)
                {
                    centers[index] = left + (diameter / 2f) + (index * (diameter + gap));
                }

                if (activeLight >= 0 && activeLight < 3)
                {
                    DrawGlow(
                        graphics,
                        centers[activeLight],
                        centerY,
                        diameter,
                        ActiveEdgeColors[activeLight]);
                }

                for (int index = 0; index < 3; index++)
                {
                    if (index == activeLight)
                    {
                        DrawActiveLight(
                            graphics,
                            centers[index],
                            centerY,
                            diameter,
                            ActiveEdgeColors[index],
                            ActiveCenterColors[index]);
                    }
                    else
                    {
                        DrawInactiveLight(graphics, centers[index], centerY, diameter, index);
                    }
                }
            }
            finally
            {
                graphics.Restore(state);
            }

            using (GraphicsPath highlight = CreateRoundRect(
                1.25f,
                1.25f,
                width - 2.5f,
                height - 2.5f,
                (height - 2.5f) / 2f))
            using (Pen highlightPen = new Pen(Color.FromArgb(26, 255, 255, 255), 1f))
            {
                graphics.DrawPath(highlightPen, highlight);
            }
        }

        using (GraphicsPath border = CreateRoundRect(
            0.65f,
            0.65f,
            width - 1.3f,
            height - 1.3f,
            (height - 1.3f) / 2f))
        using (LinearGradientBrush borderBrush = new LinearGradientBrush(
            new RectangleF(0f, 0f, width, height),
            Color.FromArgb(235, 211, 217, 224),
            Color.FromArgb(235, 47, 53, 60),
            45f))
        using (Pen borderPen = new Pen(borderBrush, 1f))
        {
            graphics.DrawPath(borderPen, border);
        }
    }

    private static void DrawGlow(Graphics graphics, float centerX, float centerY, float diameter, Color color)
    {
        float glowDiameter = diameter * 1.55f;
        using (GraphicsPath glowPath = new GraphicsPath())
        {
            glowPath.AddEllipse(
                centerX - (glowDiameter / 2f),
                centerY - (glowDiameter / 2f),
                glowDiameter,
                glowDiameter);
            using (PathGradientBrush glow = new PathGradientBrush(glowPath))
            {
                glow.CenterColor = Color.FromArgb(124, color.R, color.G, color.B);
                glow.SurroundColors = new Color[] { Color.FromArgb(0, color.R, color.G, color.B) };
                glow.CenterPoint = new PointF(centerX, centerY);
                graphics.FillPath(glow, glowPath);
            }
        }
    }

    private static void DrawInactiveLight(Graphics graphics, float centerX, float centerY, float diameter, int index)
    {
        RectangleF rect = new RectangleF(
            centerX - (diameter / 2f),
            centerY - (diameter / 2f),
            diameter,
            diameter);
        using (LinearGradientBrush brush = new LinearGradientBrush(
            rect,
            InactiveTopColors[index],
            InactiveBottomColors[index],
            90f))
        {
            graphics.FillEllipse(brush, rect);
        }
        using (Pen ring = new Pen(Color.FromArgb(90, 0, 0, 0), 1f))
        {
            graphics.DrawEllipse(ring, rect);
        }
    }

    private static void DrawActiveLight(
        Graphics graphics,
        float centerX,
        float centerY,
        float diameter,
        Color edgeColor,
        Color centerColor)
    {
        RectangleF rect = new RectangleF(
            centerX - (diameter / 2f),
            centerY - (diameter / 2f),
            diameter,
            diameter);
        using (GraphicsPath path = new GraphicsPath())
        {
            path.AddEllipse(rect);
            using (PathGradientBrush brush = new PathGradientBrush(path))
            {
                brush.CenterColor = centerColor;
                brush.SurroundColors = new Color[] { edgeColor };
                brush.CenterPoint = new PointF(centerX - (diameter * 0.12f), centerY - (diameter * 0.16f));
                graphics.FillPath(brush, path);
            }
        }
        using (SolidBrush specular = new SolidBrush(Color.FromArgb(112, 255, 255, 255)))
        {
            float highlightSize = diameter * 0.29f;
            graphics.FillEllipse(
                specular,
                centerX - (diameter * 0.31f),
                centerY - (diameter * 0.35f),
                highlightSize,
                highlightSize);
        }
    }

    internal static GraphicsPath CreateRoundRect(float x, float y, float width, float height, float radius)
    {
        GraphicsPath path = new GraphicsPath();
        float diameter = radius * 2f;
        path.AddArc(x, y, diameter, diameter, 180f, 90f);
        path.AddArc(x + width - diameter, y, diameter, diameter, 270f, 90f);
        path.AddArc(x + width - diameter, y + height - diameter, diameter, diameter, 0f, 90f);
        path.AddArc(x, y + height - diameter, diameter, diameter, 90f, 90f);
        path.CloseFigure();
        return path;
    }
}

internal sealed class NetworkTooltipForm : Form
{
    private const int WS_EX_TRANSPARENT = 0x00000020;
    private const int WS_EX_TOOLWINDOW = 0x00000080;
    private const int WS_EX_LAYERED = 0x00080000;
    private const int WS_EX_NOACTIVATE = 0x08000000;
    private const int LogicalWidth = 360;
    private const int LogicalHeight = 244;

    private static readonly Color GoodColor = Color.FromArgb(76, 242, 148);
    private static readonly Color CongestedColor = Color.FromArgb(255, 189, 51);
    private static readonly Color OfflineColor = Color.FromArgb(255, 92, 102);
    private static readonly Color UnknownColor = Color.FromArgb(140, 151, 163);

    private readonly string fontFamily;
    private readonly string titleText;
    private readonly string statusGood;
    private readonly string statusCongested;
    private readonly string statusOffline;
    private readonly string statusUnknown;
    private readonly string latencyFormat;
    private readonly string latencyPlaceholder;
    private readonly string chartCaption;
    private readonly string liveCaption;
    private readonly string uploadLabel;
    private readonly string downloadLabel;
    private readonly string connectionsLabel;
    private readonly string legendGood;
    private readonly string legendCongested;
    private readonly string legendOffline;
    private readonly string emptyHistoryText;
    private readonly string agoEight;
    private readonly string agoFour;
    private readonly string nowLabel;

    private NetworkState currentState = NetworkState.Unknown;
    private int currentLatencyMs = -1;
    private LatencySample[] history = new LatencySample[0];
    private NetworkMetricSnapshot metrics;
    private float layoutScale = 1f;

    public NetworkTooltipForm()
    {
        bool chinese = IsChineseCulture();
        fontFamily = chinese ? "Microsoft YaHei UI" : "Segoe UI";
        titleText = chinese ? "网络波动 · 近 8 小时" : "Network fluctuations · 8 h";
        statusGood = chinese ? "网络良好" : "Good";
        statusCongested = chinese ? "网络拥堵" : "Congested";
        statusOffline = chinese ? "网络断开" : "Offline";
        statusUnknown = chinese ? "正在检测" : "Checking";
        latencyFormat = chinese ? "延迟 {0} ms" : "Latency {0} ms";
        latencyPlaceholder = chinese ? "延迟 --" : "Latency --";
        chartCaption = chinese ? "延迟 (ms)" : "Latency (ms)";
        liveCaption = chinese ? "实时网络" : "Live network";
        uploadLabel = chinese ? "上行" : "Upload";
        downloadLabel = chinese ? "下行" : "Download";
        connectionsLabel = chinese ? "连接数" : "Connections";
        legendGood = chinese ? "良好" : "Good";
        legendCongested = chinese ? "拥堵" : "Congested";
        legendOffline = chinese ? "断开" : "Offline";
        emptyHistoryText = chinese ? "正在积累历史数据" : "Collecting history";
        agoEight = chinese ? "8 小时前" : "8h ago";
        agoFour = chinese ? "4 小时前" : "4h ago";
        nowLabel = chinese ? "现在" : "Now";

        FormBorderStyle = FormBorderStyle.None;
        ShowInTaskbar = false;
        StartPosition = FormStartPosition.Manual;
        TopMost = true;
        AutoScaleMode = AutoScaleMode.None;
        Text = "DeepSeek Harness Network Traffic Light Details";
        SetStyle(
            ControlStyles.UserPaint
            | ControlStyles.AllPaintingInWmPaint
            | ControlStyles.OptimizedDoubleBuffer
            | ControlStyles.Opaque,
            true);
    }

    protected override bool ShowWithoutActivation
    {
        get { return true; }
    }

    protected override CreateParams CreateParams
    {
        get
        {
            CreateParams parameters = base.CreateParams;
            parameters.ExStyle |= WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_LAYERED | WS_EX_NOACTIVATE;
            return parameters;
        }
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
    }

    protected override void OnPaint(PaintEventArgs e)
    {
    }

    public static Size GetWindowSize(float scale)
    {
        return new Size(
            (int)Math.Round(LogicalWidth * scale),
            (int)Math.Round(LogicalHeight * scale));
    }

    public void ShowContent(
        NetworkState state,
        int latencyMs,
        LatencySample[] samples,
        NetworkMetricSnapshot snapshot,
        Rectangle bounds,
        float scale)
    {
        if (!IsHandleCreated) CreateHandle();
        currentState = state;
        currentLatencyMs = latencyMs;
        history = samples ?? new LatencySample[0];
        metrics = snapshot;
        layoutScale = scale;
        if (Bounds != bounds) Bounds = bounds;
        if (!Visible) Show();
        RenderSurface();
        NativeMethods.SetWindowPos(
            Handle,
            NativeMethods.HWND_TOPMOST,
            0,
            0,
            0,
            0,
            NativeMethods.SWP_NOMOVE | NativeMethods.SWP_NOSIZE | NativeMethods.SWP_NOACTIVATE);
    }

    public void HideContent()
    {
        if (Visible) Hide();
    }

    private void RenderSurface()
    {
        if (!IsHandleCreated) return;
        int width = Width;
        int height = Height;
        if (width <= 0 || height <= 0) return;

        using (Bitmap bitmap = new Bitmap(width, height, PixelFormat.Format32bppPArgb))
        {
            using (Graphics graphics = Graphics.FromImage(bitmap))
            {
                graphics.Clear(Color.Transparent);
                graphics.SmoothingMode = SmoothingMode.AntiAlias;
                graphics.PixelOffsetMode = PixelOffsetMode.HighQuality;
                graphics.CompositingQuality = CompositingQuality.HighQuality;
                graphics.TextRenderingHint = TextRenderingHint.AntiAliasGridFit;
                DrawContent(graphics, width, height);
            }
            LayeredSurface.Update(Handle, bitmap, Left, Top);
        }
    }

    private void DrawContent(Graphics graphics, int width, int height)
    {
        float scale = layoutScale;
        if (scale <= 0f) scale = 1f;
        float pad = 18f * scale;
        float contentWidth = width - (pad * 2f);

        using (GraphicsPath panel = TaskbarOverlayForm.CreateRoundRect(0f, 0f, width, height, 14f * scale))
        {
            RectangleF bounds = new RectangleF(0f, 0f, width, height);
            using (LinearGradientBrush background = new LinearGradientBrush(
                bounds,
                Color.FromArgb(255, 21, 25, 31),
                Color.FromArgb(255, 9, 12, 16),
                90f))
            {
                graphics.FillPath(background, panel);
            }
        }

        using (GraphicsPath border = TaskbarOverlayForm.CreateRoundRect(
            0.6f * scale,
            0.6f * scale,
            width - (1.2f * scale),
            height - (1.2f * scale),
            13.4f * scale))
        using (Pen borderPen = new Pen(Color.FromArgb(215, 64, 74, 86), 1f * scale))
        {
            graphics.DrawPath(borderPen, border);
        }

        float right = width - pad;
        using (Font titleFont = new Font(fontFamily, 14f * scale, FontStyle.Bold, GraphicsUnit.Pixel))
        using (Font statusFont = new Font(fontFamily, 11.5f * scale, FontStyle.Bold, GraphicsUnit.Pixel))
        using (Font smallFont = new Font(fontFamily, 10f * scale, FontStyle.Regular, GraphicsUnit.Pixel))
        using (Font chartFont = new Font(fontFamily, 8.5f * scale, FontStyle.Regular, GraphicsUnit.Pixel))
        using (Font liveFont = new Font(fontFamily, 9.5f * scale, FontStyle.Regular, GraphicsUnit.Pixel))
        using (Font metricLabelFont = new Font(fontFamily, 9.5f * scale, FontStyle.Regular, GraphicsUnit.Pixel))
        using (Font metricValueFont = new Font(fontFamily, 14.5f * scale, FontStyle.Bold, GraphicsUnit.Pixel))
        using (Font emptyFont = new Font(fontFamily, 10f * scale, FontStyle.Regular, GraphicsUnit.Pixel))
        using (SolidBrush titleBrush = new SolidBrush(Color.FromArgb(244, 247, 251)))
        using (SolidBrush mutedBrush = new SolidBrush(Color.FromArgb(139, 152, 166)))
        using (SolidBrush valueBrush = new SolidBrush(Color.FromArgb(244, 247, 251)))
        {
            graphics.DrawString(titleText, titleFont, titleBrush, pad, 11f * scale);

            string statusText = GetStatusLabel(currentState);
            Color statusColor = GetStatusColor(currentState);
            SizeF statusSize = graphics.MeasureString(statusText, statusFont);
            float statusX = right - statusSize.Width;
            float statusY = 9f * scale;
            using (SolidBrush statusBrush = new SolidBrush(statusColor))
            {
                graphics.DrawString(statusText, statusFont, statusBrush, statusX, statusY);
                float dotSize = 7f * scale;
                graphics.FillEllipse(
                    statusBrush,
                    statusX - dotSize - (5f * scale),
                    statusY + ((statusSize.Height - dotSize) / 2f),
                    dotSize,
                    dotSize);
            }

            string latencyText;
            if (currentLatencyMs >= 0 && (currentState == NetworkState.Good || currentState == NetworkState.Congested))
            {
                latencyText = string.Format(CultureInfo.InvariantCulture, latencyFormat, currentLatencyMs);
            }
            else
            {
                latencyText = latencyPlaceholder;
            }
            SizeF latencySize = graphics.MeasureString(latencyText, smallFont);
            graphics.DrawString(latencyText, smallFont, mutedBrush, right - latencySize.Width, 25f * scale);

            RectangleF chartRect = new RectangleF(pad, 47f * scale, contentWidth, 118f * scale);
            using (GraphicsPath chartPath = TaskbarOverlayForm.CreateRoundRect(
                chartRect.X,
                chartRect.Y,
                chartRect.Width,
                chartRect.Height,
                10f * scale))
            {
                using (SolidBrush chartFill = new SolidBrush(Color.FromArgb(255, 15, 20, 26)))
                {
                    graphics.FillPath(chartFill, chartPath);
                }
                using (Pen chartBorder = new Pen(Color.FromArgb(255, 33, 41, 50), 1f * scale))
                {
                    graphics.DrawPath(chartBorder, chartPath);
                }
            }

            DrawChart(graphics, chartRect, scale, chartFont, emptyFont, mutedBrush);
            DrawLiveMetrics(graphics, pad, contentWidth, scale, liveFont, metricLabelFont, metricValueFont, mutedBrush, valueBrush);
        }
    }

    private void DrawChart(
        Graphics graphics,
        RectangleF chartRect,
        float scale,
        Font chartFont,
        Font emptyFont,
        Brush mutedBrush)
    {
        float captionY = chartRect.Y + (5f * scale);
        graphics.DrawString(chartCaption, chartFont, mutedBrush, chartRect.X + (10f * scale), captionY);

        float legendRight = chartRect.Right - (10f * scale);
        DrawLegendItem(graphics, legendOffline, OfflineColor, ref legendRight, captionY, scale, chartFont, mutedBrush);
        DrawLegendItem(graphics, legendCongested, CongestedColor, ref legendRight, captionY, scale, chartFont, mutedBrush);
        DrawLegendItem(graphics, legendGood, GoodColor, ref legendRight, captionY, scale, chartFont, mutedBrush);

        float plotLeft = chartRect.X + (30f * scale);
        float plotRight = chartRect.Right - (8f * scale);
        float plotTop = chartRect.Y + (23f * scale);
        float plotBottom = chartRect.Y + (101f * scale);
        float plotHeight = plotBottom - plotTop;
        RectangleF plotRect = new RectangleF(plotLeft, plotTop, plotRight - plotLeft, plotHeight);

        DateTime now = DateTime.UtcNow;
        DateTime windowStart = now.AddHours(-8);
        int maxLatency = 0;
        int validCount = 0;
        int windowCount = 0;
        for (int index = 0; index < history.Length; index++)
        {
            LatencySample sample = history[index];
            if (sample.TimestampUtc < windowStart || sample.TimestampUtc > now.AddSeconds(10)) continue;
            windowCount++;
            if (sample.State == NetworkState.Good || sample.State == NetworkState.Congested)
            {
                validCount++;
                if (sample.LatencyMs > maxLatency) maxLatency = sample.LatencyMs;
            }
        }

        int yMax = 100;
        if (maxLatency > 0)
        {
            yMax = Math.Max(100, (int)Math.Ceiling((maxLatency * 1.1) / 100.0) * 100);
        }

        using (Pen gridPen = new Pen(Color.FromArgb(52, 255, 255, 255), 1f * scale))
        {
            graphics.DrawLine(gridPen, plotLeft, plotTop, plotRight, plotTop);
            graphics.DrawLine(gridPen, plotLeft, plotTop + (plotHeight / 2f), plotRight, plotTop + (plotHeight / 2f));
            graphics.DrawLine(gridPen, plotLeft, plotBottom, plotRight, plotBottom);
        }

        string topLabel = yMax.ToString(CultureInfo.InvariantCulture);
        string midLabel = (yMax / 2).ToString(CultureInfo.InvariantCulture);
        string bottomLabel = "0";
        DrawAxisLabel(graphics, topLabel, chartFont, mutedBrush, plotLeft - (6f * scale), plotTop);
        DrawAxisLabel(graphics, midLabel, chartFont, mutedBrush, plotLeft - (6f * scale), plotTop + (plotHeight / 2f));
        DrawAxisLabel(graphics, bottomLabel, chartFont, mutedBrush, plotLeft - (6f * scale), plotBottom);

        using (Pen goodPen = new Pen(GoodColor, 1.6f * scale))
        using (Pen congestedPen = new Pen(CongestedColor, 1.6f * scale))
        using (Pen offlinePen = new Pen(OfflineColor, 1.8f * scale))
        using (SolidBrush goodDot = new SolidBrush(GoodColor))
        using (SolidBrush congestedDot = new SolidBrush(CongestedColor))
        {
            goodPen.StartCap = LineCap.Round;
            goodPen.EndCap = LineCap.Round;
            congestedPen.StartCap = LineCap.Round;
            congestedPen.EndCap = LineCap.Round;
            offlinePen.StartCap = LineCap.Round;
            offlinePen.EndCap = LineCap.Round;

            GraphicsState state = graphics.Save();
            graphics.SetClip(plotRect, CombineMode.Intersect);
            try
            {
                bool previousValid = false;
                DateTime previousTime = DateTime.MinValue;
                float previousX = 0f;
                float previousY = 0f;
                double windowMilliseconds = 8.0 * 60.0 * 60.0 * 1000.0;
                double plotWidth = plotRight - plotLeft;

                for (int index = 0; index < history.Length; index++)
                {
                    LatencySample sample = history[index];
                    if (sample.TimestampUtc < windowStart || sample.TimestampUtc > now.AddSeconds(10)) continue;
                    if (sample.State != NetworkState.Good && sample.State != NetworkState.Congested && sample.State != NetworkState.Offline)
                    {
                        previousValid = false;
                        continue;
                    }

                    float x = plotLeft + (float)(((sample.TimestampUtc - windowStart).TotalMilliseconds / windowMilliseconds) * plotWidth);
                    if (x < plotLeft) x = plotLeft;
                    if (x > plotRight) x = plotRight;

                    if (sample.State == NetworkState.Offline)
                    {
                        graphics.DrawLine(offlinePen, x, plotBottom, x, plotBottom - (6f * scale));
                        previousValid = false;
                        continue;
                    }

                    float y = plotBottom - (float)(((double)sample.LatencyMs / yMax) * plotHeight);
                    if (y < plotTop) y = plotTop;
                    if (y > plotBottom) y = plotBottom;

                    if (previousValid && (sample.TimestampUtc - previousTime).TotalSeconds <= 30.0)
                    {
                        Pen linePen = sample.State == NetworkState.Congested ? congestedPen : goodPen;
                        graphics.DrawLine(linePen, previousX, previousY, x, y);
                    }
                    else
                    {
                        float dotSize = 2.6f * scale;
                        SolidBrush dotBrush = sample.State == NetworkState.Congested ? congestedDot : goodDot;
                        graphics.FillEllipse(dotBrush, x - (dotSize / 2f), y - (dotSize / 2f), dotSize, dotSize);
                    }

                    previousValid = true;
                    previousTime = sample.TimestampUtc;
                    previousX = x;
                    previousY = y;
                }
            }
            finally
            {
                graphics.Restore(state);
            }
        }

        if (windowCount == 0)
        {
            SizeF emptySize = graphics.MeasureString(emptyHistoryText, emptyFont);
            graphics.DrawString(
                emptyHistoryText,
                emptyFont,
                mutedBrush,
                plotLeft + ((plotRight - plotLeft - emptySize.Width) / 2f),
                plotTop + ((plotHeight - emptySize.Height) / 2f));
        }

        DrawTimeLabel(graphics, agoEight, chartFont, mutedBrush, plotLeft, chartRect.Y + 104f * scale, 1);
        DrawTimeLabel(graphics, agoFour, chartFont, mutedBrush, (plotLeft + plotRight) / 2f, chartRect.Y + 104f * scale, 0);
        DrawTimeLabel(graphics, nowLabel, chartFont, mutedBrush, plotRight, chartRect.Y + 104f * scale, -1);
    }

    private void DrawLiveMetrics(
        Graphics graphics,
        float pad,
        float contentWidth,
        float scale,
        Font liveFont,
        Font labelFont,
        Font valueFont,
        Brush mutedBrush,
        Brush valueBrush)
    {
        graphics.DrawString(liveCaption, liveFont, mutedBrush, pad, 172f * scale);

        float tileGap = 8f * scale;
        float tileWidth = (contentWidth - (2f * tileGap)) / 3f;
        float tileTop = 185f * scale;
        float tileHeight = 47f * scale;

        string uploadValue = FormatRate(metrics.RatesValid, metrics.UploadBytesPerSecond);
        string downloadValue = FormatRate(metrics.RatesValid, metrics.DownloadBytesPerSecond);
        string connectionsValue = metrics.ConnectionsValid
            ? metrics.ConnectionCount.ToString(CultureInfo.InvariantCulture)
            : "—";

        DrawMetricTile(graphics, pad, tileTop, tileWidth, tileHeight, scale, uploadLabel, uploadValue, labelFont, valueFont, mutedBrush, valueBrush);
        DrawMetricTile(graphics, pad + tileWidth + tileGap, tileTop, tileWidth, tileHeight, scale, downloadLabel, downloadValue, labelFont, valueFont, mutedBrush, valueBrush);
        DrawMetricTile(graphics, pad + ((tileWidth + tileGap) * 2f), tileTop, tileWidth, tileHeight, scale, connectionsLabel, connectionsValue, labelFont, valueFont, mutedBrush, valueBrush);
    }

    private void DrawMetricTile(
        Graphics graphics,
        float x,
        float y,
        float width,
        float height,
        float scale,
        string label,
        string value,
        Font labelFont,
        Font valueFont,
        Brush labelBrush,
        Brush valueBrush)
    {
        using (GraphicsPath tile = TaskbarOverlayForm.CreateRoundRect(x, y, width, height, 8f * scale))
        {
            using (SolidBrush fill = new SolidBrush(Color.FromArgb(255, 20, 26, 33)))
            {
                graphics.FillPath(fill, tile);
            }
            using (Pen tileBorder = new Pen(Color.FromArgb(255, 36, 45, 54), 1f * scale))
            {
                graphics.DrawPath(tileBorder, tile);
            }
        }
        graphics.DrawString(label, labelFont, labelBrush, x + (10f * scale), y + (6f * scale));
        graphics.DrawString(value, valueFont, valueBrush, x + (10f * scale), y + (19f * scale));
    }

    private static void DrawLegendItem(
        Graphics graphics,
        string text,
        Color color,
        ref float right,
        float y,
        float scale,
        Font font,
        Brush textBrush)
    {
        SizeF size = graphics.MeasureString(text, font);
        right -= size.Width;
        graphics.DrawString(text, font, textBrush, right, y);
        float dotSize = 5.2f * scale;
        right -= dotSize + (4f * scale);
        using (SolidBrush dotBrush = new SolidBrush(color))
        {
            graphics.FillEllipse(dotBrush, right, y + ((size.Height - dotSize) / 2f), dotSize, dotSize);
        }
        right -= 9f * scale;
    }

    private static void DrawAxisLabel(Graphics graphics, string text, Font font, Brush brush, float right, float centerY)
    {
        SizeF size = graphics.MeasureString(text, font);
        graphics.DrawString(text, font, brush, right - size.Width, centerY - (size.Height / 2f));
    }

    private static void DrawTimeLabel(Graphics graphics, string text, Font font, Brush brush, float x, float y, int alignment)
    {
        SizeF size = graphics.MeasureString(text, font);
        float drawX = x;
        if (alignment == 0) drawX = x - (size.Width / 2f);
        else if (alignment < 0) drawX = x - size.Width;
        graphics.DrawString(text, font, brush, drawX, y);
    }

    private string GetStatusLabel(NetworkState state)
    {
        if (state == NetworkState.Good) return statusGood;
        if (state == NetworkState.Congested) return statusCongested;
        if (state == NetworkState.Offline) return statusOffline;
        return statusUnknown;
    }

    private static Color GetStatusColor(NetworkState state)
    {
        if (state == NetworkState.Good) return GoodColor;
        if (state == NetworkState.Congested) return CongestedColor;
        if (state == NetworkState.Offline) return OfflineColor;
        return UnknownColor;
    }

    private static string FormatRate(bool valid, double bytesPerSecond)
    {
        if (!valid) return "—";
        double value = bytesPerSecond;
        if (value < 1024.0)
        {
            return ((long)Math.Round(value)).ToString(CultureInfo.InvariantCulture) + " B/s";
        }
        if (value < 1024.0 * 1024.0)
        {
            return (value / 1024.0).ToString("0.#", CultureInfo.InvariantCulture) + " KB/s";
        }
        if (value < 1024.0 * 1024.0 * 1024.0)
        {
            return (value / (1024.0 * 1024.0)).ToString("0.#", CultureInfo.InvariantCulture) + " MB/s";
        }
        return (value / (1024.0 * 1024.0 * 1024.0)).ToString("0.##", CultureInfo.InvariantCulture) + " GB/s";
    }

    private static bool IsChineseCulture()
    {
        return CultureInfo.CurrentUICulture.TwoLetterISOLanguageName.Equals("zh", StringComparison.OrdinalIgnoreCase);
    }
}

internal sealed class TaskbarOverlayApplication : ApplicationContext
{
    private const uint SYNCHRONIZE = 0x00100000;
    private const uint WAIT_TIMEOUT = 0x00000102;
    private const int ERROR_INVALID_PARAMETER = 87;

    private readonly string statusFile;
    private readonly int parentPid;
    private readonly TaskbarOverlayForm overlay;
    private readonly Timer timer;
    private readonly Timer hoverTimer;
    private readonly NetworkTooltipForm tooltip;
    private readonly NetworkMetricsSampler metrics;
    private readonly Regex statusPattern = new Regex("\"status\"\\s*:\\s*\"([A-Za-z]+)\"", RegexOptions.Compiled);
    private readonly Regex latencyPattern = new Regex("\"latency\"\\s*:\\s*(\\d+|null)", RegexOptions.Compiled);
    private readonly List<LatencySample> history = new List<LatencySample>();
    private int tickCount;
    private int missingTicks;
    private int activeLight = -1;
    private DateTime lastStatusWriteUtc = DateTime.MinValue;
    private NetworkState currentState = NetworkState.Unknown;
    private int currentLatencyMs = -1;
    private bool hovering;
    private DateTime hoverStartedUtc;
    private bool exiting;

    public TaskbarOverlayApplication(string statusFile, int parentPid)
    {
        this.statusFile = statusFile;
        this.parentPid = parentPid;
        overlay = new TaskbarOverlayForm();
        tooltip = new NetworkTooltipForm();
        metrics = new NetworkMetricsSampler();
        metrics.Sample();

        timer = new Timer();
        timer.Interval = 500;
        timer.Tick += OnTick;

        hoverTimer = new Timer();
        hoverTimer.Interval = 100;
        hoverTimer.Tick += OnHoverTick;

        UpdateStatus();
        UpdateOverlay();
        timer.Start();
        hoverTimer.Start();
    }

    private void OnTick(object sender, EventArgs e)
    {
        try
        {
            tickCount++;
            if ((tickCount % 4) == 0 && !ParentAlive())
            {
                ExitHelper();
                return;
            }
            UpdateStatus();
            UpdateOverlay();
            if ((tickCount % 2) == 0)
            {
                metrics.Sample();
                if (tooltip.Visible) PresentTooltip();
            }
        }
        catch
        {
            // Keep the last light and position through transient failures.
        }
    }

    private bool ParentAlive()
    {
        IntPtr handle = NativeMethods.OpenProcess(SYNCHRONIZE, false, parentPid);
        if (handle == IntPtr.Zero)
        {
            // ERROR_INVALID_PARAMETER means the PID no longer exists. Do not drop
            // the overlay on a transient access-denied result; the status-file
            // timeout is the fallback exit path.
            return Marshal.GetLastWin32Error() != ERROR_INVALID_PARAMETER;
        }
        try
        {
            return NativeMethods.WaitForSingleObject(handle, 0) == WAIT_TIMEOUT;
        }
        finally
        {
            NativeMethods.CloseHandle(handle);
        }
    }

    private void UpdateStatus()
    {
        try
        {
            if (!File.Exists(statusFile))
            {
                // The Host removes the status file on cleanup. Exit if it stays gone,
                // even if the Host process could not stop this helper directly.
                missingTicks++;
                if (missingTicks >= 20) ExitHelper();
                return;
            }
            missingTicks = 0;

            DateTime writeTime = File.GetLastWriteTimeUtc(statusFile);
            if (writeTime == lastStatusWriteUtc) return;

            string raw = File.ReadAllText(statusFile, Encoding.UTF8);
            if (string.IsNullOrEmpty(raw)) return;
            Match match = statusPattern.Match(raw);
            if (!match.Success) return;

            string status = match.Groups[1].Value;
            NetworkState state;
            if (status == "offline")
            {
                state = NetworkState.Offline;
                activeLight = 0;
            }
            else if (status == "congested")
            {
                state = NetworkState.Congested;
                activeLight = 1;
            }
            else if (status == "good")
            {
                state = NetworkState.Good;
                activeLight = 2;
            }
            else
            {
                state = NetworkState.Unknown;
                activeLight = -1;
            }

            int latency = -1;
            Match latencyMatch = latencyPattern.Match(raw);
            if (latencyMatch.Success && latencyMatch.Groups[1].Value != "null")
            {
                int parsed;
                if (int.TryParse(
                    latencyMatch.Groups[1].Value,
                    NumberStyles.Integer,
                    CultureInfo.InvariantCulture,
                    out parsed))
                {
                    latency = parsed;
                }
            }

            lastStatusWriteUtc = writeTime;
            currentState = state;
            currentLatencyMs = latency;

            if (state != NetworkState.Unknown)
            {
                LatencySample sample = new LatencySample();
                sample.TimestampUtc = writeTime;
                sample.LatencyMs = latency;
                sample.State = state;
                history.Add(sample);
                DateTime cutoff = DateTime.UtcNow.AddHours(-8);
                while (history.Count > 0 && history[0].TimestampUtc < cutoff)
                {
                    history.RemoveAt(0);
                }
            }
        }
        catch
        {
            // Keep the last light through transient read/parse problems.
        }
    }

    private void OnHoverTick(object sender, EventArgs e)
    {
        try
        {
            if (exiting) return;
            bool inside = overlay.Visible && overlay.Bounds.Contains(Cursor.Position);
            if (inside)
            {
                if (!hovering)
                {
                    hovering = true;
                    hoverStartedUtc = DateTime.UtcNow;
                }
                if (!tooltip.Visible && (DateTime.UtcNow - hoverStartedUtc).TotalMilliseconds >= 250.0)
                {
                    PresentTooltip();
                }
            }
            else
            {
                hovering = false;
                if (tooltip.Visible) tooltip.HideContent();
            }
        }
        catch
        {
        }
    }

    private void PresentTooltip()
    {
        if (!overlay.Visible) return;
        IntPtr taskbar = NativeMethods.FindWindow("Shell_TrayWnd", null);
        if (taskbar == IntPtr.Zero) return;
        NativeMethods.RECT taskbarRect;
        if (!NativeMethods.GetWindowRect(taskbar, out taskbarRect)) return;

        IntPtr monitor = NativeMethods.MonitorFromWindow(taskbar, NativeMethods.MONITOR_DEFAULTTONEAREST);
        NativeMethods.MONITORINFO monitorInfo = new NativeMethods.MONITORINFO();
        monitorInfo.cbSize = Marshal.SizeOf(typeof(NativeMethods.MONITORINFO));
        if (!NativeMethods.GetMonitorInfo(monitor, ref monitorInfo)) return;

        float scale = overlay.Height / 32f;
        if (scale < 0.75f) scale = 0.75f;
        if (scale > 1.75f) scale = 1.75f;
        Size windowSize = NetworkTooltipForm.GetWindowSize(scale);
        int gap = Math.Max(6, (int)Math.Round(10.0 * scale));
        int centerX = overlay.Left + (overlay.Width / 2);
        int x = centerX - (windowSize.Width / 2);
        int minX = monitorInfo.rcMonitor.Left + gap;
        int maxX = monitorInfo.rcMonitor.Right - gap - windowSize.Width;
        if (maxX < minX) maxX = minX;
        if (x < minX) x = minX;
        if (x > maxX) x = maxX;

        int y;
        bool taskbarAtBottom = ((taskbarRect.Top + taskbarRect.Bottom) / 2)
            >= ((monitorInfo.rcMonitor.Top + monitorInfo.rcMonitor.Bottom) / 2);
        if (taskbarAtBottom)
        {
            y = taskbarRect.Top - gap - windowSize.Height;
            if (y < monitorInfo.rcMonitor.Top + gap) y = monitorInfo.rcMonitor.Top + gap;
        }
        else
        {
            y = taskbarRect.Bottom + gap;
            if (y + windowSize.Height > monitorInfo.rcMonitor.Bottom - gap)
            {
                y = monitorInfo.rcMonitor.Bottom - gap - windowSize.Height;
            }
        }

        LatencySample[] snapshot = history.ToArray();
        Rectangle bounds = new Rectangle(x, y, windowSize.Width, windowSize.Height);
        tooltip.ShowContent(currentState, currentLatencyMs, snapshot, metrics.Snapshot, bounds, scale);
    }

    private void UpdateOverlay()
    {
        IntPtr taskbar = NativeMethods.FindWindow("Shell_TrayWnd", null);
        if (taskbar == IntPtr.Zero || !NativeMethods.IsWindowVisible(taskbar))
        {
            HideOverlay();
            return;
        }

        NativeMethods.RECT taskbarRect;
        if (!NativeMethods.GetWindowRect(taskbar, out taskbarRect))
        {
            HideOverlay();
            return;
        }
        int taskbarWidth = taskbarRect.Right - taskbarRect.Left;
        int taskbarHeight = taskbarRect.Bottom - taskbarRect.Top;
        if (taskbarWidth <= 0 || taskbarHeight <= 0 || taskbarWidth <= taskbarHeight)
        {
            // Horizontal taskbars only; a horizontal traffic light cannot fit
            // inside a vertical Windows taskbar.
            HideOverlay();
            return;
        }

        IntPtr monitor = NativeMethods.MonitorFromWindow(taskbar, NativeMethods.MONITOR_DEFAULTTONEAREST);
        NativeMethods.MONITORINFO monitorInfo = new NativeMethods.MONITORINFO();
        monitorInfo.cbSize = Marshal.SizeOf(typeof(NativeMethods.MONITORINFO));
        if (!NativeMethods.GetMonitorInfo(monitor, ref monitorInfo))
        {
            HideOverlay();
            return;
        }

        int visibleWidth = Math.Min(taskbarRect.Right, monitorInfo.rcMonitor.Right)
            - Math.Max(taskbarRect.Left, monitorInfo.rcMonitor.Left);
        int visibleHeight = Math.Min(taskbarRect.Bottom, monitorInfo.rcMonitor.Bottom)
            - Math.Max(taskbarRect.Top, monitorInfo.rcMonitor.Top);
        if ((visibleWidth * 2 < taskbarWidth) || (visibleHeight * 2 < taskbarHeight))
        {
            // Hidden or almost-hidden auto-hide taskbar.
            HideOverlay();
            return;
        }

        if (ForegroundCoversMonitor(monitorInfo.rcMonitor))
        {
            // A fullscreen app has covered the taskbar.
            HideOverlay();
            return;
        }

        IntPtr tray = FindDescendant(taskbar, "TrayNotifyWnd");
        NativeMethods.RECT trayRect;
        if (tray == IntPtr.Zero || !NativeMethods.GetWindowRect(tray, out trayRect))
        {
            // Never guess a location inside the notification area.
            HideOverlay();
            return;
        }

        double scale = taskbarHeight / 40.0;
        if (scale < 0.75) scale = 0.75;
        if (scale > 1.75) scale = 1.75;

        int height = (int)Math.Round(32.0 * scale);
        int maximumHeight = taskbarHeight - 4;
        if (height > maximumHeight) height = maximumHeight;
        if (height < 18)
        {
            HideOverlay();
            return;
        }

        int width = (int)Math.Round(height * 2.5f);
        int margin = Math.Max(4, (int)Math.Round(8.0 * scale));
        int rightLimit = trayRect.Left - margin;
        int x;

        // The running-app strip has a flexible empty tail on the standard
        // Windows 10 taskbar. Its right end is the safest spot: it is inside
        // the taskbar, away from the notification area and the News &
        // Interests widget. If that strip is absent (other taskbar layouts),
        // fall back to just left of the notification area.
        IntPtr appList = FindDescendant(taskbar, "MSTaskListWClass");
        NativeMethods.RECT appListRect;
        if (appList != IntPtr.Zero
            && NativeMethods.GetWindowRect(appList, out appListRect)
            && appListRect.Right > appListRect.Left)
        {
            if (appListRect.Right - appListRect.Left < width + (2 * margin))
            {
                HideOverlay();
                return;
            }
            x = appListRect.Right - margin - width;
            if (x < appListRect.Left + margin)
            {
                HideOverlay();
                return;
            }
        }
        else
        {
            x = rightLimit - width;
        }

        int leftLimit = taskbarRect.Left + margin;
        if (x < leftLimit) x = leftLimit;
        if (x + width > rightLimit) x = rightLimit - width;
        if (x < leftLimit || x + width > rightLimit)
        {
            HideOverlay();
            return;
        }
        int y = taskbarRect.Top + ((taskbarHeight - height) / 2);
        Rectangle bounds = new Rectangle(x, y, width, height);

        overlay.Present(activeLight, bounds, true);
        NativeMethods.SetWindowPos(
            overlay.Handle,
            NativeMethods.HWND_TOPMOST,
            0,
            0,
            0,
            0,
            NativeMethods.SWP_NOMOVE | NativeMethods.SWP_NOSIZE | NativeMethods.SWP_NOACTIVATE);
    }

    private static bool ForegroundCoversMonitor(NativeMethods.RECT monitor)
    {
        IntPtr foreground = NativeMethods.GetForegroundWindow();
        if (foreground == IntPtr.Zero) return false;

        StringBuilder className = new StringBuilder(256);
        NativeMethods.GetClassName(foreground, className, className.Capacity);
        string name = className.ToString();
        if (name == "Progman" || name == "WorkerW"
            || name == "Shell_TrayWnd" || name == "Shell_SecondaryTrayWnd")
        {
            return false;
        }

        NativeMethods.RECT rect;
        if (!NativeMethods.GetWindowRect(foreground, out rect)) return false;
        return rect.Left <= monitor.Left + 2
            && rect.Top <= monitor.Top + 2
            && rect.Right >= monitor.Right - 2
            && rect.Bottom >= monitor.Bottom - 2;
    }

    private static IntPtr FindDescendant(IntPtr parent, string className)
    {
        IntPtr found = IntPtr.Zero;
        NativeMethods.EnumChildWindows(parent, delegate(IntPtr hWnd, IntPtr lParam)
        {
            StringBuilder name = new StringBuilder(256);
            NativeMethods.GetClassName(hWnd, name, name.Capacity);
            if (name.ToString() == className)
            {
                found = hWnd;
                return false;
            }
            return true;
        }, IntPtr.Zero);
        return found;
    }

    private void HideOverlay()
    {
        overlay.Present(activeLight, overlay.Bounds, false);
        if (tooltip.Visible) tooltip.HideContent();
        hovering = false;
    }

    private void ExitHelper()
    {
        if (exiting) return;
        exiting = true;
        try { hoverTimer.Stop(); } catch { }
        try { timer.Stop(); } catch { }
        try { tooltip.HideContent(); } catch { }
        try { overlay.Hide(); } catch { }
        try { ExitThread(); } catch { }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            try { hoverTimer.Stop(); hoverTimer.Dispose(); } catch { }
            try { timer.Stop(); timer.Dispose(); } catch { }
            try { tooltip.Dispose(); } catch { }
            try { overlay.Dispose(); } catch { }
        }
        base.Dispose(disposing);
    }
}
