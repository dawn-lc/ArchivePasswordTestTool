namespace ArchivePasswordTestTool
{
    /// <summary>
    /// 打开归档失败：绝大多数是密码不匹配——header 加密 / 全加密包在 Open 阶段
    /// 就校验密码，密码错误必然失败。单独异常类型让测试循环只吞掉这一类
    /// "预期内的密码失败"，不把 OOM、dll 加载失败等真实故障伪装成"未找到密码"。
    /// </summary>
    internal sealed class ArchivePasswordException(int hresult, Exception? innerException = null)
        : Exception($"Cannot open archive: wrong password or corrupted data (HRESULT 0x{hresult:X8}).", innerException);

    /// <summary>
    /// 归档本身不完整或不可读：分卷缺失、文件被截断、结构损坏。
    /// <para>
    /// 单独立一类是因为它和「密码错误」的结论完全相反：密码错误要换字典，文件不全只能去补文件。
    /// 拿不到条目时若一律当成「header 加密」，每个密码试下来都是 false，最终会把
    /// 「你的文件不全」报成「未找到正确的解压密码」（而且是确定口吻、退出码 0）。
    /// </para>
    /// <para>
    /// 抛出点集中在 <see cref="ArchiveContext"/> 的构造函数（开测前的三道检查）与
    /// <see cref="ArchiveContext.ReclassifyZeroItems"/>；捕获点只有 <c>Runner</c> 的统一错误出口，
    /// 以及需要「先判断残缺、再决定要不要测密」的调用方。
    /// </para>
    /// </summary>
    internal sealed class ArchiveIncompleteException(string message) : Exception(message);
}
