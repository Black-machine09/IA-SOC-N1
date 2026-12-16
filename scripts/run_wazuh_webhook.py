#!/usr/bin/env python3
"""Start the standalone Wazuh alert receiver."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import settings
from services.wazuh_webhook import create_server


def main() -> None:
    logging.basicConfig(
        level=settings.LOG_LEVEL,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    server = create_server()
    logging.getLogger(__name__).info(
        "Wazuh webhook listening on %s:%s",
        settings.WEBHOOK_BIND_HOST,
        settings.WEBHOOK_PORT,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logging.getLogger(__name__).info("Stopping Wazuh webhook")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
