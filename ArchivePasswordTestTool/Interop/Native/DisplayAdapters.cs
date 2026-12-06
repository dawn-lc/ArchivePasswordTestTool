namespace ArchivePasswordTestTool
{
    /// <summary>
    /// 枚举本机的显示适配器名称。
    /// <para>
    /// <b>为什么用 <c>EnumDisplayDevicesW</c> 而不是别的</b>：本程序以 Native AOT 发布，
    /// WMI 在裁剪后不可用（<c>System.Management</c> 依赖内置 COM，编译期即报错），
    /// 而 DXGI 需要额外引入 D3D 互操作。枚举显示适配器是 <c>user32</c> 的一个调用，
    /// 不到 1 ms、无进程启动、无需额外依赖。
    /// </para>
    /// <para>
    /// 它只给出<b>名字</b>：「这算不算可用显卡」「是不是软件渲染」属于业务判断，
    /// 由调用方（<c>HashcatDeviceProbe</c>）决定，这里不掺入任何策略。
    /// </para>
    /// </summary>
    internal static class DisplayAdapters
    {
        /// <summary>适配器数量上限（正常情况下远小于此值，仅用于防止异常环境下死循环）</summary>
        private const uint MaxAdapters = 32;

        /// <summary>枚举所有显示适配器的设备名。失败返回空列表，绝不抛</summary>
        public static IReadOnlyList<string> EnumerateNames()
        {
            var names = new List<string>();

            if (!OperatingSystem.IsWindows())
            {
                return names;
            }

            try
            {
                for (uint index = 0; index < MaxAdapters; index++)
                {
                    if (!TryGetAdapter(index, out string? name))
                    {
                        // 索引越界即枚举结束
                        break;
                    }

                    if (!string.IsNullOrWhiteSpace(name))
                    {
                        names.Add(name);
                    }
                }
            }
            catch (Exception)
            {
                // DllNotFound / EntryPointNotFound 等：返回已收集到的部分，调用方按「没有」处理
            }

            return names;
        }

        private static unsafe bool TryGetAdapter(uint index, out string? name)
        {
            name = null;

            var device = new DisplayDeviceW { Cb = (uint)sizeof(DisplayDeviceW) };
            if (!EnumDisplayDevicesW(null, index, ref device, 0))
            {
                return false;
            }

            name = new string(device.DeviceString);
            return true;
        }

        /// <summary>
        /// <c>DISPLAY_DEVICEW</c>（Windows SDK <c>wingdi.h</c>）。
        /// 用定长字符数组而不是 <c>ByValTStr</c>：后者依赖运行期封送存根，
        /// 在 Native AOT 裁剪下不可靠；这里直接按结构体布局读取，行为可预期。
        /// </summary>
        [System.Runtime.InteropServices.StructLayout(
            System.Runtime.InteropServices.LayoutKind.Sequential,
            CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        private unsafe struct DisplayDeviceW
        {
            public uint Cb;

            public fixed char DeviceName[32];

            public fixed char DeviceString[128];

            public uint StateFlags;

            public fixed char DeviceId[128];

            public fixed char DeviceKey[128];
        }

        [System.Runtime.InteropServices.DllImport(
            "user32.dll",
            CharSet = System.Runtime.InteropServices.CharSet.Unicode,
            SetLastError = true)]
        [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
        private static extern unsafe bool EnumDisplayDevicesW(
            string? lpDevice,
            uint iDevNum,
            ref DisplayDeviceW lpDisplayDevice,
            uint dwFlags);
    }
}
