"""双击启动 CMIS 写码文件解析工具图形界面（.pyw 无控制台窗口）。

也可用命令行启动:
    python -m cmis_analyzer gui [file.bin]
"""

import sys
from pathlib import Path

# 双击运行时 pythonw.exe 的工作目录可能不是本文件所在目录，
# 显式把项目根目录加入 sys.path 以便找到 cmis_analyzer 包。
sys.path.insert(0, str(Path(__file__).resolve().parent))

from cmis_analyzer.gui import main

if __name__ == "__main__":
    sys.exit(main())
