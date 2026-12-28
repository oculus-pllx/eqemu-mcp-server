"""Files that hold server secrets are never returned: by name, by content, through links, '..', logs or search."""

import json
import os
import shutil
import time

import pytest
from mcp import Client

from eqemu_mcp import helpers, secret_files, tools_docs, tools_quests, tools_server, tools_source
from eqemu_mcp.mcp_server import EQEmuMCPServer

DB_PASSWORD = "Pw-only-for-tests-91"
PANEL_KEY = "0123456789abcdef" * 4
WEBHOOK = "https://discord.com/api/webhooks/123456/abcDEF-ghi"
CONFIG = {
    "server": {
        "database": {"db": "peq", "username": "eqemu", "password": DB_PASSWORD},
        "world": {"longname": "Test server"},
    },
    "web-admin": {"discord": {"crash_log_webhook": WEBHOOK}},
    "spire": {"encryption_key": PANEL_KEY},
}
SECRETS = (DB_PASSWORD, PANEL_KEY, WEBHOOK)


@pytest.fixture(params=["rg", "grep"])
def searcher(request, monkeypatch):
    """Run the searches with ripgrep and with the grep fallback."""
    if request.param == "rg":
        if not shutil.which("rg"):
            pytest.skip("ripgrep is not installed")
        monkeypatch.setenv("RG_PATH", "rg")
    else:
        monkeypatch.setenv("RG_PATH", "/nonexistent/rg")
    return request.param


@pytest.fixture
def tree(tmp_path, monkeypatch):
    server = tmp_path / "server"
    quests = server / "quests"
    source = tmp_path / "code"
    docs = tmp_path / "docs"
    for folder in (quests / "qeynos", server / "logs" / "zone", server / "logs" / "crashes", source / "zone",
                   docs / "server", docs / "schema" / "npcs", docs / "quest-api" / "methods"):
        folder.mkdir(parents=True)
    (server / "eqemu_config.json").write_text(json.dumps(CONFIG, indent=2))
    (quests / "qeynos" / "Guard.lua").write_text("function event_say(e)\n  e.self:Say('password please')\nend\n")
    (source / "zone" / "attack.cpp").write_text("int damage = 1; // --files\n")
    (docs / "server" / "config.md").write_text('Example:\n"password": "eqemu-example"\n')
    (server / "logs" / "world_1.log").write_text("World is up\n")
    for module in (helpers, secret_files, tools_docs, tools_quests, tools_server, tools_source):
        for name, value in (("SERVER_PATH", server), ("QUESTS_PATH", quests), ("SOURCE_PATH", source),
                            ("DOCS_PATH", docs)):
            if hasattr(module, name):
                monkeypatch.setattr(module, name, value)
    return tmp_path


async def call(tool, **args):
    mcp = EQEmuMCPServer("eqemu-test")
    for module in (tools_docs, tools_quests, tools_server, tools_source):
        module.register(mcp)
    async with Client(mcp) as client:
        result = await client.call_tool(tool, args)
    text = "\n".join(part.text for part in result.content)
    for secret in SECRETS:
        assert secret not in text, f"{tool}({args}) returned a secret"
    return text


# ---- by name ----

@pytest.mark.parametrize("name", [
    "eqemu_config.json", "./eqemu_config.json", "logs/../eqemu_config.json", "EQEMU_CONFIG.JSON.bak",
    "login.json", "install_config.yaml", ".env", ".env.production", ".my.cnf", "tls/server.key", ".ssh/id_ed25519",
])
async def test_secret_file_names_are_refused(tree, name):
    path = tree / "server" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.write_text("nothing a content rule would notice")

    assert secret_files.REFUSED in await call("read_server_file", path=name)


# ---- by content, whatever the name ----

@pytest.mark.parametrize("name,content", [
    ("notes.txt", json.dumps(CONFIG)),
    ("quests/qeynos/copy.lua", json.dumps(CONFIG, indent=1)),
    ("half.json", '{"database": {"password": "another-secret-77",'),
    ("settings.yaml", "mysql_password: another-secret-77\n"),
    ("settings.ini", "[client]\npassword = another-secret-77\n"),
    ("shell.txt", "export DB_PASSWORD='another-secret-77'\n"),
    ("cert.txt", "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n"),
    ("quests/plugins.pl", f"my $dbh = connect('{DB_PASSWORD}');\n"),
    ("quests/connect.pl", 'my $db_password = "another-secret-77";\n'),
    ("start.sh", "PASSWORD=another-secret-77 ./run\n"),
    ("hook.txt", f"post to {WEBHOOK}\n"),
])
async def test_secret_content_is_refused(tree, name, content):
    (tree / "server" / name).write_text(content)

    text = await call("read_server_file", path=name)
    assert secret_files.REFUSED in text
    assert "another-secret-77" not in text


async def test_utf16_copy_is_refused(tree):
    (tree / "server" / "copy.txt").write_text(json.dumps(CONFIG), encoding="utf-16")

    assert secret_files.REFUSED in await call("read_server_file", path="copy.txt")


async def test_ordinary_files_are_still_readable(tree):
    (tree / "server" / "empty.json").write_text('{"password": "", "token": null, "allow_token_login": true}')
    (tree / "server" / "clean.json").write_text('{"password": "(redacted)", "key": "***REDACTED***"}')

    assert "password please" in await call("read_quest_file", zone="qeynos", filename="Guard.lua")
    assert "damage" in await call("get_source_file", path="zone/attack.cpp")
    assert "eqemu-example" in await call("read_doc", path="server/config.md")
    assert "allow_token_login" in await call("read_server_file", path="empty.json")
    assert "(redacted)" in await call("read_server_file", path="clean.json")


async def test_source_with_sql_about_passwords_is_readable_but_not_with_our_own_secret(tree):
    source = tree / "code" / "zone" / "db.cpp"
    source.write_text("auto q = fmt::format(\"UPDATE account SET password = '{}'\", hash);\n")
    assert "UPDATE account" in await call("get_source_file", path="zone/db.cpp")

    source.write_text(f'const char* pw = "{DB_PASSWORD}";\n')
    assert secret_files.REFUSED in await call("get_source_file", path="zone/db.cpp")


@pytest.mark.parametrize("text", ["a" * 400_000, "mysql " * 60_000, "password" * 40_000, '"' * 200_000])
def test_one_long_line_does_not_stall_the_rules(tree, text):
    started = time.monotonic()
    for suffix in (".txt", ".lua", ".cpp"):
        secret_files.secret_content(text, suffix, set())
    secret_files.scrub(text)
    assert time.monotonic() - started < 5


# ---- links and '..' ----

async def test_links_to_secret_files_are_refused(tree):
    server = tree / "server"
    (server / "readme.txt").symlink_to(server / "eqemu_config.json")
    (server / "quests" / "qeynos" / "Lnk.lua").symlink_to("../../eqemu_config.json")
    os.link(server / "eqemu_config.json", server / "hard.txt")
    (server / "logs" / "world_9.log").symlink_to("../eqemu_config.json")
    (server / "logs" / "crashes" / "crash.log").symlink_to("../../eqemu_config.json")

    assert secret_files.REFUSED in await call("read_server_file", path="readme.txt")
    assert secret_files.REFUSED in await call("read_server_file", path="hard.txt")
    assert secret_files.REFUSED in await call("read_quest_file", zone="qeynos", filename="Lnk.lua")
    assert secret_files.REFUSED in await call("get_server_logs", log_type="world_9.log")
    assert secret_files.REFUSED in await call("get_crash_logs")


async def test_links_out_of_the_configured_folders_are_refused(tree):
    outside = tree / "outside.txt"
    outside.write_text("private note")
    (tree / "server" / "out.txt").symlink_to(outside)
    (tree / "server" / "outdir").symlink_to(tree)

    assert "private note" not in await call("read_server_file", path="out.txt")
    assert "private note" not in await call("read_server_file", path="outdir/outside.txt")
    assert "outside.txt" not in await call("list_server_files", directory="outdir")


async def test_links_between_the_configured_folders_still_work(tree):
    (tree / "server" / "plugins").symlink_to(tree / "server" / "quests" / "qeynos")
    (tree / "server" / "opcodes").symlink_to(tree / "code" / "zone")

    assert "password please" in await call("read_server_file", path="plugins/Guard.lua")
    assert "damage" in await call("read_server_file", path="opcodes/attack.cpp")


@pytest.mark.parametrize("tool,args", [
    ("read_server_file", {"path": "../outside.txt"}),
    ("read_quest_file", {"zone": "..", "filename": "eqemu_config.json"}),
    ("read_quest_file", {"zone": "qeynos", "filename": "../../eqemu_config.json"}),
    ("get_source_file", {"path": "../server/eqemu_config.json"}),
    ("list_source_files", {"directory": "zone", "pattern": "../../server/*"}),
    ("get_server_logs", {"log_type": "../eqemu_config.json"}),
    ("get_server_logs", {"log_type": "logs/../eqemu_config.json"}),
    ("read_doc", {"path": "../server/outside"}),
    ("get_server_doc", {"topic": "../../outside"}),
    ("get_quest_api_doc", {"subject": "../../../outside"}),
    ("get_schema_doc", {"table": "../../outside"}),
])
async def test_dot_dot_never_leaves_the_folder(tree, tool, args):
    (tree / "outside.txt").write_text("private note")
    (tree / "outside.md").write_text("private note")
    (tree / "server" / "outside.md").write_text("private note")

    text = await call(tool, **args)
    assert "private note" not in text
    assert "eqemu_config.json" not in text.replace("logs/../eqemu_config.json", "").replace("../eqemu_config.json", "")


async def test_a_folder_with_the_same_beginning_is_outside(tree):
    (tree / "docs-private").mkdir()
    (tree / "docs-private" / "x.md").write_text("private note")

    assert "private note" not in await call("read_doc", path="../docs-private/x.md")


# ---- search ----

async def test_search_leaves_secret_files_out(tree, searcher):
    quests = tree / "server" / "quests"
    (quests / "eqemu_config.json").write_text(json.dumps(CONFIG, indent=2))
    (quests / "qeynos" / "notes.txt").write_text(json.dumps(CONFIG, indent=2))
    (tree / "code" / "copy.json").write_text(json.dumps(CONFIG, indent=2))
    (tree / "docs" / "copy.md").write_text(f"our password is {DB_PASSWORD}\n")

    text = await call("search_quests", pattern="password")
    assert "Guard.lua" in text
    assert "notes.txt" not in text and "eqemu_config" not in text
    assert "copy.json" not in await call("search_source", pattern="password")
    docs = await call("search_docs", query="password")
    assert "server/config.md" in docs and "copy.md" not in docs


async def test_search_filter_cannot_bring_a_secret_file_back(tree, searcher):
    (tree / "code" / "eqemu_config.json").write_text(json.dumps(CONFIG, indent=2))

    for file_filter in ("eqemu_config.json", "*.json", "--no-ignore", "!*.cpp"):
        assert "eqemu_config" not in await call("search_source", pattern="password", file_filter=file_filter)


async def test_search_in_a_linked_folder_is_refused(tree, searcher):
    (tree / "elsewhere").mkdir()
    (tree / "elsewhere" / "a.lua").write_text("private note")
    (tree / "server" / "quests" / "linked").symlink_to(tree / "elsewhere")

    assert "private note" not in await call("search_quests", pattern="private", zone="linked")


# ---- logs and the config tool ----

async def test_logs_are_scrubbed(tree):
    old_key = "fedcba9876543210" * 4
    (tree / "server" / "logs" / "spire.log").write_text(
        f"Initialized new encryption key encryption_key \x1b[0m{old_key}\n"
        f"Running command mysqladmin ping -ueqemu -panother-secret-77\n"
        f"password: another-secret-77\n{PANEL_KEY} and {DB_PASSWORD}\n{WEBHOOK}\nInvalid password for account bob\nPlayers online: 3\n")

    text = await call("get_server_logs", log_type="spire.log")
    assert old_key not in text and "another-secret-77" not in text
    assert "Players online: 3" in text and "password for account bob" in text


async def test_config_tool_redacts_every_secret(tree):
    text = await call("get_server_config")

    assert "Test server" in text and '"db": "peq"' in text
