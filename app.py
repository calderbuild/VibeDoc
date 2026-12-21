"""VibeDoc v2.0 Web Studio FastAPI/Uvicorn 启动入口。

支持 `python app.py` 直接启动，也支持 `uvicorn app:app` 生产挂载。
默认监听 `0.0.0.0:7860`（可通过 `HOST` / `PORT` 环境变量覆盖）。
"""

from __future__ import annotations

import logging
from typing import Optional

import uvicorn

from config import AppConfig, load_config
from vibedoc import __version__
from vibedoc.web import create_app

# 启动横幅分隔线常量
BANNER_RULE = "=" * 62

logger = logging.getLogger(__name__)


def _configure_logging(cfg: AppConfig) -> None:
    """按应用配置初始化基础日志级别与格式。"""
    level = getattr(logging, cfg.log_level, logging.INFO)
    logging.basicConfig(level=level, format=cfg.log_format)


def _print_startup_banner(cfg: AppConfig) -> None:
    """输出不含任何密钥的清晰启动摘要。"""
    summary = cfg.get_config_summary()
    ai_info = summary["ai_model"]
    mode_label = (
        f"{ai_info['provider']} ({ai_info['model']}) [live]"
        if ai_info["is_live"]
        else "offline deterministic (zero API keys needed)"
    )
    print(BANNER_RULE)
    print(f"VibeDoc v{__version__} - Bidirectional Architecture Studio")
    print(f"Studio URL : http://{cfg.host}:{cfg.port}")
    print(f"Health API : http://{cfg.host}:{cfg.port}/api/health")
    print(f"AI Engine  : {mode_label}")
    print(BANNER_RULE)


def main(app_config: Optional[AppConfig] = None) -> None:
    """校验配置、打印启动横幅并运行 Uvicorn HTTP 服务。"""
    cfg = app_config if app_config is not None else load_config()
    _configure_logging(cfg)

    # 配置异常仅作显式告警，不影响零密钥离线工作台启动
    config_errors = cfg.validate_config()
    if config_errors:
        for field_name, reason in config_errors.items():
            logger.warning("Configuration warning [%s]: %s", field_name, reason)

    _print_startup_banner(cfg)
    uvicorn.run(
        create_app(cfg),
        host=cfg.host,
        port=cfg.port,
        log_level=cfg.log_level.lower(),
    )


# 供 `uvicorn app:app` 与外部导入复用的标准 ASGI 实例
app = create_app()


if __name__ == "__main__":
    main()
