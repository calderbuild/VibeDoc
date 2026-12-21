"""VibeDoc v2.0 仓库顶层包元数据与核心入口导出。"""

import sys
from pathlib import Path

# 确保通过父目录包路径导入（例如直接运行 pytest）时也能定位仓库根模块
_REPO_ROOT = str(Path(__file__).resolve().parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from config import AppConfig, load_config  # noqa: E402
from vibedoc import (  # noqa: E402
    ArchitectureReport,
    AuditFinding,
    SpecPack,
    __author__,
    __email__,
    __license__,
    __repository__,
    __version__,
)
from vibedoc.web import create_app  # noqa: E402

__description__ = (
    "VibeDoc v2.0 - Bidirectional AI Architecture Studio: "
    "Backend Lens + AI-Agent-Ready Spec Studio"
)

__all__ = [
    "__version__",
    "__author__",
    "__license__",
    "__email__",
    "__repository__",
    "__description__",
    "AppConfig",
    "load_config",
    "create_app",
    "ArchitectureReport",
    "AuditFinding",
    "SpecPack",
]
