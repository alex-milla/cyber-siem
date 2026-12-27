"""Tests de feeds de IoC: parsers, upsert idempotente y aislamiento de errores."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import create_engine
from sqlmodel import Session, SQLModel, select

from app.models import Ioc
from detection import feeds


TWEETFEED_SAMPLE = """2026-12-27 01:00:08,mgreen27,url,http://31.77.170.54,,https://x.com/m/1
2026-12-27 01:00:08,mgreen27,ip,31.77.170.54,,https://x.com/m/1
2026-12-27 02:04:02,masaomi346,domain,Cart-Registration-Payment.asarico21.com,#phishing,https://x.com/m/2
2026-12-27 02:04:02,masaomi346,url,https://cart-registration-payment.asarico21.com/login,#phishing,https://x.com/m/2
2026-12-27 02:05:00,user,ip,no-es-ip,,https://x.com/m/3
2026-12-27 02:06:00,user,domain,not a domain,,https://x.com/m/3
2026-12-27 02:07:00,user,cve,CVE-2026-1234,,https://x.com/m/4
2026-12-27 02:08:00,user,url,https://[2001:db8::1]:8443/x,,https://x.com/m/5
"""

OPENPHISH_SAMPLE = """https://webapp--trezor.gitbook.io/us
https://www.roblox.com.ps/communities/9229674342/unset#!/about
http://203.0.113.55/login.php
# comentario
no-es-url
"""

UA_TEXT = "0security\nARIA-X/0.1 (authorized security research)\n# comentario\n"
IP_TEXT = "101.53.80.20\nno-ip\n2001:db8::5\n"
DOMAIN_TEXT = "api.aliasrobotics.com\nB8T.SHOP.\nnot_domain\n"


def make_session(tmp_path):
    eng = create_engine(f"sqlite:///{(tmp_path / 'feeds.db').as_posix()}")
    SQLModel.metadata.create_all(eng)
    return Session(eng)


def test_parse_tweetfeed():
    items = feeds.parse_tweetfeed(TWEETFEED_SAMPLE)
    assert ("ip", "31.77.170.54") in items
    assert ("domain", "cart-registration-payment.asarico21.com") in items
    assert ("ip", "2001:db8::1") in items
    assert not any("no-es-ip" in v for _, v in items)
    assert not any("cve" in v.lower() for _, v in items)
    assert len(items) == len(set(items))
    assert feeds.parse_tweetfeed("") == []


def test_parse_openphish_y_artex():
    items = feeds.parse_openphish(OPENPHISH_SAMPLE)
    assert ("domain", "webapp--trezor.gitbook.io") in items
    assert ("domain", "www.roblox.com.ps") in items
    assert ("ip", "203.0.113.55") in items
    assert not any("comentario" in v for _, v in items)
    assert len(items) == 3

    items = feeds.parse_artex_lists(UA_TEXT, IP_TEXT, DOMAIN_TEXT)
    assert ("user_agent", "0security") in items
    assert ("user_agent", "ARIA-X/0.1 (authorized security research)") in items
    assert ("ip", "101.53.80.20") in items
    assert ("ip", "2001:db8::5") in items
    assert ("domain", "api.aliasrobotics.com") in items
    assert ("domain", "b8t.shop") in items
    assert len(items) == 6


def test_run_feeds_upsert_idempotente_y_errores_aislados(tmp_path):
    session = make_session(tmp_path)
    fetchers = {
        "tweetfeed": lambda: [("ip", "31.77.170.54"), ("domain", "malo.example"), ("ip", "31.77.170.54"), ("raro", "x")],
        "openphish": lambda: (_ for _ in ()).throw(RuntimeError("red caída")),
        "artex": lambda: [("user_agent", "ARTEX-Scanner/1.2"), ("ip", "31.77.170.54")],
    }
    summary = feeds.run_feeds(session, fetchers)
    assert summary["tweetfeed"] == {"fetched": 4, "inserted": 2, "skipped": 1, "error": None}
    assert summary["openphish"]["error"].startswith("RuntimeError: red caída")
    assert summary["openphish"]["inserted"] == 0
    assert summary["artex"] == {"fetched": 2, "inserted": 2, "skipped": 0, "error": None}

    rows = session.exec(select(Ioc).order_by(Ioc.source, Ioc.type, Ioc.value)).all()
    assert [(i.source, i.type, i.value) for i in rows] == [
        ("artex", "ip", "31.77.170.54"),       # misma IP que tweetfeed pero otra fuente: permitido
        ("artex", "user_agent", "ARTEX-Scanner/1.2"),
        ("tweetfeed", "domain", "malo.example"),
        ("tweetfeed", "ip", "31.77.170.54"),
    ]
    assert all(i.created_at.tzinfo is not None for i in rows)

    # Segunda pasada de los mismos datos: todo ya existe, no duplica
    summary2 = feeds.run_feeds(session, {
        "tweetfeed": lambda: [("ip", "31.77.170.54"), ("domain", "malo.example")],
        "openphish": lambda: [],
        "artex": lambda: [("user_agent", "ARTEX-Scanner/1.2")],
    })
    assert summary2["tweetfeed"] == {"fetched": 2, "inserted": 0, "skipped": 2, "error": None}
    assert summary2["artex"] == {"fetched": 1, "inserted": 0, "skipped": 1, "error": None}
    assert len(session.exec(select(Ioc)).all()) == 4
    session.close()


def test_download_text_rechaza_url_no_https():
    try:
        feeds._download_text("http://example.com/feed.txt")
        raise AssertionError("debió fallar")
    except ValueError as exc:
        assert "no permitida" in str(exc)
