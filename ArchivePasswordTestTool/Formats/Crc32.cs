namespace ArchivePasswordTestTool
{
    /// <summary>
    /// 标准 CRC-32（多项式 <c>0xEDB88320</c>，反射算法）。
    /// <para>
    /// 归档格式到处都在用它，而且用法各不相同：RAR4 的 <c>HEAD_CRC</c> 取低 16 位、RAR5 的头与数据都用完整 32 位、
    /// ZIP 的条目校验也在这里。放在主项目里而不是测试里，是因为「快筛判断加密头是否正确」也必须用它——
    /// 测试与生产各写一份，两份表一旦不一致，表现就是「快筛说密码对、7-Zip 说不对」这种最难查的错。
    /// </para>
    /// </summary>
    internal static class Crc32
    {
        private static readonly uint[] Table = BuildTable();

        private static uint[] BuildTable()
        {
            var table = new uint[256];
            for (uint i = 0; i < 256; i++)
            {
                uint c = i;
                for (int k = 0; k < 8; k++)
                {
                    c = (c & 1) != 0 ? 0xEDB88320u ^ (c >> 1) : c >> 1;
                }

                table[i] = c;
            }

            return table;
        }

        public static uint Compute(ReadOnlySpan<byte> data)
        {
            uint crc = 0xFFFFFFFF;
            foreach (byte b in data)
            {
                crc = Table[(crc ^ b) & 0xFF] ^ (crc >> 8);
            }

            return crc ^ 0xFFFFFFFF;
        }
    }
}
