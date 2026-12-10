using System.Runtime.CompilerServices;

// 允许测试项目访问 internal 成员（如 ArchiveFormatDetector.DetectArchiveFormat、VolumeSet.TryCollect）
[assembly: InternalsVisibleTo("ArchivePasswordTestTool.Tests")]
