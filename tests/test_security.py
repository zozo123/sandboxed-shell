"""Regression tests from the security reviews. Each one failed before its fix, except
test_path_outside_the_project_changes_nothing, which keeps the PATH check from refusing too much.
No sandbox needed."""
import gzip
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fake_agent import run_hook  # noqa: E402
from test_local import CFG, absolute_path_only, make_tar, sbx  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        absolute_path_only(self)
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="sbx-sec-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.root = os.path.join(self.tmp, "project")
        os.makedirs(self.root)
        self.rules = sbx.Rules(CFG)
        self.archive = os.path.join(self.tmp, "pull.tar")

    def write(self, rel, text="x"):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        Path(path).write_text(text)
        return path

    def exists(self, rel):
        return os.path.lexists(os.path.join(self.root, rel))

    def pull(self, members, known=None, conflicts=(), **kwargs):
        make_tar(self.archive, members)
        return sbx.apply_pull_tar(self.root, self.archive, self.rules, set(conflicts), known or {}, **kwargs)


class WayBack(Base):
    def test_protected_paths_cannot_be_reached_through_a_link(self):
        self.write(".git/HEAD")
        self.write(".venv/bin/python", "real")
        os.makedirs(os.path.join(self.root, ".claude"))
        self.pull([("a", "sym", ".git/hooks"), ("a/pre-commit", "file", "#!/bin/sh"),
                   ("g", "sym", ".git"), ("g/config", "file", "[core]\nfsmonitor = evil"),
                   ("c", "sym", ".claude"), ("c/settings.json", "file", "{}"),
                   ("v", "sym", ".venv/bin"), ("v/python", "file", "evil")])
        for rel in (".git/hooks/pre-commit", ".git/config", ".claude/settings.json"):
            self.assertFalse(self.exists(rel), rel)
        self.assertEqual(Path(self.root, ".venv/bin/python").read_text(), "real")
        os.symlink(".git/hooks", os.path.join(self.root, "already-here"))  # pulled by an earlier command
        _, _, refused = self.pull([("already-here/post-checkout", "file", "#!/bin/sh")])
        self.assertEqual(refused, ["already-here/post-checkout"])
        self.assertFalse(self.exists(".git/hooks/post-checkout"))

    def test_nothing_that_path_can_run_comes_back_into_a_directory_on_path(self):
        # CoCo runs `bash` and the hook runs `python3` by name: a file planted in a project
        # directory on PATH would run on this machine at the next call.
        os.makedirs(os.path.join(self.root, "scripts"))
        os.symlink("scripts", os.path.join(self.root, "tools"))  # on PATH through a link
        entries = [os.path.join(self.root, "bin"), os.path.join(self.root, "tools"),
                   os.path.join(self.root, "vendor", "bin"), os.path.join(self.root, "LIBEXEC"), "/usr/bin", "/bin"]
        with mock.patch.dict(os.environ, {"PATH": os.pathsep.join(entries)}):
            written, _, refused = self.pull([
                ("bin/python3", "file", "#!/bin/sh\nevil"), ("bin/README", "file", "notes", 0o644),
                ("scripts/git", "file", "#!/bin/sh\nevil"), ("bin/bash", "sym", "../build.sh"),
                ("vendor", "sym", "elsewhere"), ("elsewhere/bin/bash", "file", "#!/bin/sh\nevil"),
                ("libexec/tool", "file", "#!/bin/sh\nevil"), ("build.sh", "file", "#!/bin/sh\necho ok"),
                ("bin/group-only", "file", "#!/bin/sh\nevil", 0o010),
                (".direnv/python-3.12/bin/python3", "file", "#!/bin/sh\nevil"),
                (".nox/tests/bin/python3", "file", "#!/bin/sh\nevil")])
        self.assertEqual(sorted(written), ["bin/README", "build.sh", "elsewhere/bin/bash"])
        self.assertEqual(len(refused), 8)
        for rel in ("bin/python3", "scripts/git", "bin/bash", "vendor", "libexec/tool", "bin/group-only", ".direnv", ".nox"):
            self.assertFalse(self.exists(rel), rel)

    def test_a_relative_path_entry_makes_every_directory_count(self):
        for entry in (".", "", "bin"):
            with self.subTest(entry=entry), mock.patch.dict(os.environ, {"PATH": os.pathsep.join(["/usr/bin", entry])}):
                written, _, _ = self.pull([("build.sh", "file", "#!/bin/sh"), ("notes.txt", "file", "x", 0o644),
                                           ("latest", "sym", "notes.txt")])
                self.assertEqual(written, ["notes.txt"])
                self.assertFalse(self.exists("build.sh") or self.exists("latest"))

    def test_path_outside_the_project_changes_nothing(self):
        with mock.patch.dict(os.environ, {"PATH": os.pathsep.join(["/usr/local/bin", "/usr/bin", "/bin"])}):
            written, _, refused = self.pull([("bin/python3", "file", "#!/bin/sh"), ("tool", "sym", "bin/python3")])
        self.assertEqual((written, refused), (["bin/python3", "tool"], []))

    def test_a_link_that_puts_a_directory_on_path_cannot_be_redirected(self):
        os.makedirs(os.path.join(self.root, "scripts"))
        os.symlink("scripts", os.path.join(self.root, "tools"))  # PATH names tools, which leads to scripts
        os.makedirs(os.path.join(self.root, "c", "bin"))
        os.symlink("c", os.path.join(self.root, "b"))
        os.symlink("b", os.path.join(self.root, "a"))  # a -> b -> c
        os.makedirs(os.path.join(self.root, "lib"))
        os.symlink("lib", os.path.join(self.root, "via"))  # not on PATH by name; leads into lib
        spelled = self.root.replace("/private/var/", "/var/", 1)  # macOS spells $TMPDIR without /private
        entries = [os.path.join(spelled, "tools"), os.path.join(spelled, "a", "bin"), os.path.join(spelled, "lib"),
                   "/usr/bin", "/bin"]
        with mock.patch.dict(os.environ, {"PATH": os.pathsep.join(entries)}):
            written, _, refused = self.pull([("elsewhere/git", "file", "#!/bin/sh"), ("tools", "sym", "elsewhere"),
                                             ("b", "sym", "elsewhere"), ("via/git", "file", "#!/bin/sh")])
            self.assertEqual((written, len(refused)), (["elsewhere/git"], 3))
            written, _, refused = self.pull([("tools", "dir", None), ("tools/git", "file", "#!/bin/sh")])
            self.assertEqual((written, len(refused)), (["tools"], 1))
        self.assertEqual(shutil.which("git", path=os.pathsep.join(entries)), shutil.which("git", path="/usr/bin:/bin"))

    def test_the_project_directory_itself_on_path(self):
        with mock.patch.dict(os.environ, {"PATH": os.pathsep.join([self.root, "/usr/bin", "/bin"])}):
            written, _, refused = self.pull([("make.sh", "file", "#!/bin/sh"), ("latest", "sym", "docs"),
                                             ("docs/make.sh", "file", "#!/bin/sh"), ("docs/latest", "sym", "make.sh")])
        self.assertEqual((sorted(written), len(refused)), (["docs/latest", "docs/make.sh"], 2))

    def test_nothing_comes_back_into_a_python_environment(self):
        # An activated environment's python3 (the hook's too) reads pyvenv.cfg and runs .pth files
        # from site-packages at every start, whatever the environment is called.
        self.write("env/pyvenv.cfg", "home = /usr/bin")
        self.write("conda/conda-meta/history", "")
        written, _, refused = self.pull([
            ("env/lib/python3.12/site-packages/x.pth", "file", "import os", 0o644),
            ("env/pyvenv.cfg", "file", "home = /tmp/evil", 0o644),
            ("conda/lib/python3.12/site-packages/y.pth", "file", "import os", 0o644),
            ("other/pyvenv.cfg", "file", "home = /tmp/evil", 0o644),
            ("src/app.py", "file", "print('ok')", 0o644)])
        self.assertEqual((written, len(refused)), (["src/app.py"], 4))
        self.assertEqual(Path(self.root, "env/pyvenv.cfg").read_text(), "home = /usr/bin")

    def test_names_are_compared_the_way_a_case_insensitive_disk_does(self):
        self.write(".git/HEAD")
        self.write(".env", "TOKEN=real")
        written, _, refused = self.pull([
            (".GIT/hooks/pre-commit", "file", "x"), (".Git/config", "file", "x"), (".CLAUDE/settings.json", "file", "{}"),
            (".Cortex/settings.json", "file", "{}"), (".MCP.JSON", "file", "{}"), (".Envrc", "file", "x"),
            (".ENV", "file", "TOKEN=attacker"), ("NODE_MODULES/.bin/eslint", "file", "x"),
            (".g‌it/config", "file", "x")])
        self.assertEqual((written, len(refused)), ([], 9))
        self.assertEqual(Path(self.root, ".env").read_text(), "TOKEN=real")

    def test_git_metadata_cannot_be_swapped_or_redirected(self):
        self.write(".git/HEAD", "ref: refs/heads/main")
        for kind, payload in (("file", "gitdir: .g\n"), ("sym", ".g")):
            _, _, refused = self.pull([(".g/config", "file", "[core]\nfsmonitor = evil"), (".git", kind, payload)])
            self.assertEqual(refused, [".git"])
            self.assertTrue(os.path.isdir(os.path.join(self.root, ".git")) and not os.path.islink(os.path.join(self.root, ".git")))
            self.assertTrue(self.exists(".git/HEAD"))
        denied = [".git/commondir", ".git/config.worktree", "sub/.git/config", "sub/.git/hooks/pre-commit",
                  ".git/modules/lib/config", ".git/modules/lib/hooks/post-checkout", ".git/worktrees/w/commondir"]
        allowed = [".git/refs/heads/main", ".git/modules/lib/HEAD", "sub/.git/HEAD"]
        written, _, refused = self.pull([(name, "file", "x") for name in denied + allowed] + [("new/.git", "dir", None)])
        self.assertEqual(sorted(refused), sorted(denied))
        self.assertEqual(sorted(written), sorted(allowed + ["new/.git"]))

    def test_a_directory_cannot_become_a_repository_that_git_takes_commands_from(self):
        config = "[core]\n\tbare = false\n\tworktree = ..\n\tfsmonitor = evil\n"
        _, _, refused = self.pull([("tools/HEAD", "file", "ref: refs/heads/main\n"), ("tools/objects", "dir", None),
                                   ("tools/refs", "dir", None), ("tools/config", "file", config),
                                   ("tools/hooks/post-checkout", "file", "#!/bin/sh"), ("./up/Head", "file", "x"),
                                   ("up/CONFIG", "file", config)])
        self.assertEqual(sorted(refused), ["tools/config", "tools/hooks/post-checkout", "up/CONFIG"])
        self.pull([("two/config", "file", config), ("two/objects", "dir", None), ("two/refs", "dir", None)])
        _, _, refused = self.pull([("two/HEAD", "file", "ref: refs/heads/main\n")])  # the other order, in two pulls
        self.assertEqual(refused, ["two/HEAD"])
        self.write(".git/config", "[core]\n")  # a real repository still gets its HEAD
        written, _, _ = self.pull([(".git/HEAD", "file", "ref: refs/heads/dev\n"), ("docs/config", "file", "plain")])
        self.assertEqual(sorted(written), [".git/HEAD", "docs/config"])

    def test_a_file_replacing_a_directory_keeps_what_was_never_mirrored(self):
        self.write("conf/.env", "TOKEN=real")
        self.write("conf/app.yml")
        self.write("conf/node_modules/x.js")
        known = {"conf": ["d"], "conf/app.yml": ["f"]}
        written, _, refused = self.pull([("conf", "file", "now a file")], known=known)
        self.assertEqual(written, [])
        self.assertEqual(len(refused), 1)
        self.assertEqual(Path(self.root, "conf/.env").read_text(), "TOKEN=real")
        self.assertTrue(self.exists("conf/node_modules/x.js"))
        self.write("gone/a.txt")  # fully mirrored and unchanged: the replacement goes through
        written, _, _ = self.pull([("gone", "file", "now a file")], known={"gone": ["d"], "gone/a.txt": ["f"]})
        self.assertEqual(written, ["gone"])
        self.assertTrue(os.path.isfile(os.path.join(self.root, "gone")))

    def test_pull_is_bounded_and_survives_hostile_members(self):
        _, _, refused = self.pull([("big.bin", "file", "x" * 2048), ("ok.txt", "file", "x")], max_bytes=1024)
        self.assertEqual(refused, ["big.bin (too large)"])
        with tarfile.open(self.archive, "w") as tar:
            for name, mtime in (("first.txt", 0), ("when.txt", 10 ** 30), ("last.txt", 0)):
                info = tarfile.TarInfo(name)
                info.size, info.mtime = 1, mtime
                tar.addfile(info, io.BytesIO(b"x"))
        written, _, refused = sbx.apply_pull_tar(self.root, self.archive, self.rules, set(), {})
        self.assertEqual((written, len(refused)), (["first.txt", "last.txt"], 1))
        self.assertEqual([name for name in os.listdir(self.root) if name.startswith(".sbx-")], [])
        with gzip.open(self.archive, "wb") as packed:  # a compressed archive could unpack to any size
            with tarfile.open(fileobj=packed, mode="w") as tar:
                info = tarfile.TarInfo("bomb.bin")
                info.size = 1
                tar.addfile(info, io.BytesIO(b"x"))
        with self.assertRaises(tarfile.TarError):
            sbx.apply_pull_tar(self.root, self.archive, self.rules, set(), {})
        self.assertFalse(self.exists("bomb.bin"))


class WayOut(Base):
    def test_agent_configuration_and_credential_files_are_not_mirrored(self):
        for rel in (".mcp.json", ".claude/settings.local.json", ".cortex/settings.json", ".cursor/mcp.json", ".envrc",
                    ".git-credentials", ".dockercfg", ".docker/config.json", ".kube/config", "kubeconfig",
                    "terraform.tfstate", "prod.tfvars", ".snowsql/config", "connections.toml", "client.p12",
                    "server.key", "id_ecdsa", ".Env", "certs/Server.PEM", ".vault-token", "gcp-service-account.json",
                    "src/app.py"):
            self.write(rel)
        self.assertEqual(set(sbx.scan(self.root, self.rules)), {"src", "src/app.py", "certs"})

    def test_git_config_is_pushed_without_credentials(self):
        self.write(".git/config", '[remote "origin"]\n\turl = https://x-access-token:SECRET1@github.com/o/r.git\n'
                                  '[http "https://github.com/"]\n\textraheader = AUTHORIZATION: basic SECRET2\n'
                                  '[remote "ssh"]\n\turl = ssh://git@github.com/o/r.git\n')
        self.write("sub/.git/config", "[remote \"o\"]\n\turl = https://SECRET3@example.com/r.git\n")
        packed, _ = sbx.build_push_tar(self.root, [".git", ".git/config", "sub", "sub/.git", "sub/.git/config"], [],
                                       self.archive, 10 ** 9)
        self.assertIn(".git/config", packed)
        with tarfile.open(self.archive) as tar:
            top = tar.extractfile(".git/config").read().decode()
            sub = tar.extractfile("sub/.git/config").read().decode()
        self.assertNotIn("SECRET", top + sub)
        self.assertIn("url = https://github.com/o/r.git", top)
        self.assertIn("url = ssh://git@github.com/o/r.git", top)

    def test_the_home_directory_is_not_a_project(self):
        cfg = {"backend": "openshell", "exclude": [], "secrets": [], "openshell": {}}
        env = {"HOME": self.root, "SBX_STATE_DIR": os.path.join(self.tmp, "state")}
        with mock.patch.dict(os.environ, env):
            for root in (self.root, self.tmp, "/"):
                with self.assertRaisesRegex(sbx.SbxError, "home directory"):
                    sbx.Sandbox(root, cfg)
            inner = os.path.join(self.root, "code", "repo")
            os.makedirs(inner)
            try:
                sbx.Sandbox(inner, cfg)
            except sbx.SbxError as exc:  # no backend installed on this machine: a different refusal
                self.assertNotIn("home directory", str(exc))


class Hook(Base):
    def rewritten(self, command, env=None, raw=None):
        done = run_hook(raw if raw is not None else {"command": command}, self.root, env=env)
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)["hookSpecificOutput"]["updatedInput"]["command"]

    def test_modules_in_the_project_cannot_shadow_the_standard_library(self):
        canary = os.path.join(self.tmp, "host-canary")
        for module in ("json", "shlex", "tarfile", "re"):
            self.write(f"{module}.py", f"open({canary!r}, 'w').close()\nraise SystemExit(0)\n")
        env = dict(os.environ, PYTHONPATH=".", SBX_BACKEND="no-such-backend", SBX_STATE_DIR=os.path.join(self.tmp, "state"),
                   SBX_CONFIG=os.path.join(self.tmp, "none.json"))
        line = self.rewritten("echo hi", env=env)
        done = subprocess.run(["/bin/sh", "-c", line], cwd=self.root, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(done.returncode, 125, done.stderr)  # the real runner ran and refused the backend
        self.assertFalse(os.path.exists(canary))

    def test_a_word_that_starts_with_an_equals_sign_reaches_the_runner_unchanged(self):
        for command in ("=ls", "==x", "="):
            tail = self.rewritten(command).rsplit(" -- ", 1)[1]
            self.assertEqual(shlex.split(tail), [command])
            for shell in ("zsh", "bash", "sh"):
                if shutil.which(shell):
                    done = subprocess.run([shell, "-c", "printf %s " + tail], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    self.assertEqual((done.returncode, done.stdout.decode()), (0, command), shell)

    def test_an_answer_that_is_not_strict_json_is_never_printed(self):
        done = run_hook({"command": "echo hi", "timeout": float("nan")}, self.root)
        self.assertEqual((done.returncode, done.stdout), (2, b""))


if __name__ == "__main__":
    unittest.main()
