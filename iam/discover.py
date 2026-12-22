import json
import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

from sources import UK, Client, feed

BOARDS = dict(
    x.split("\t")
    for x in Path(__file__).with_name("boards.tsv").read_text().splitlines()
)


def collect(now):
    def group(prefix):
        client = Client()
        out = {}
        for key in BOARDS:
            if not key.startswith(prefix):
                continue
            try:
                n, rows = feed(client, key, now)
                out[key] = dict(total=n, rows=rows)
                logging.info("%s %s %s", key, n, len(rows))
            except Exception as exc:
                logging.error("%s %s", key, type(exc).__name__)
                out[key] = dict(error=type(exc).__name__)
        return out

    from listings import extra

    with ThreadPoolExecutor(4) as pool:
        web = pool.submit(extra, now)
        feeds = {
            k: v
            for g in pool.map(group, ["ash:", "lv:", "gh:", "wk:"])
            for k, v in g.items()
        }
        return feeds | web.result()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    now = datetime.now(UK)
    Path("state").mkdir(exist_ok=True)
    Path("state/run.json").write_text(
        json.dumps(dict(at=now.isoformat(), feeds=collect(now)))
    )
