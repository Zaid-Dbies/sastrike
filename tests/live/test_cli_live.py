from typer.testing import CliRunner

from sastrike.cli import app

runner = CliRunner()


def test_live_add_and_list(tmp_path, monkeypatch):
    monkeypatch.setenv("SASTRIKE_LIVE_DIR", str(tmp_path / "live"))  # see Step 3 note
    r = runner.invoke(app, ["live", "add", "juice", "--url", "http://127.0.0.1:3000", "--kind", "local"])
    assert r.exit_code == 0, r.output
    r2 = runner.invoke(app, ["live", "list"])
    assert "juice" in r2.output and "http://127.0.0.1:3000" in r2.output


def test_live_add_with_code_path_is_allowed(tmp_path, monkeypatch):
    # any target may be added; the code path is just a link to a scan target
    monkeypatch.setenv("SASTRIKE_LIVE_DIR", str(tmp_path / "live"))
    r = runner.invoke(app, ["live", "add", "x", "--url", "http://127.0.0.1:9", "--kind", "local",
                            "--code", "targets/lab-laravel"])
    assert r.exit_code == 0, r.output


def test_accounts_add_stores_password_hidden(tmp_path, monkeypatch):
    monkeypatch.setenv("SASTRIKE_LIVE_DIR", str(tmp_path / "live"))
    stored = {}
    monkeypatch.setattr("sastrike.live.secrets.set_password",
                        lambda t, l, p: stored.__setitem__((t, l), p))
    runner.invoke(app, ["live", "add", "juice", "--url", "http://127.0.0.1:3000", "--kind", "local"])
    r = runner.invoke(app, ["live", "accounts", "add", "juice", "user_a", "--username", "a@x.io"],
                      input="hunter2\n")
    assert r.exit_code == 0, r.output
    assert stored[("juice", "user_a")] == "hunter2"
    assert "hunter2" not in r.output
