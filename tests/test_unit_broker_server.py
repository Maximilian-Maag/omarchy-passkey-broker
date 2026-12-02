#!/usr/bin/env python3
"""Unit tests for the server's build stamp.

The stamp exists so a client can tell WHICH build is answering on a port — a stale daemon from
a previous version is otherwise indistinguishable from a current one. That only works if the
stamp is derived from the right files, so the source-file filter is tested against a controlled
directory rather than the real one.
"""
import contextlib
import io
import os
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "bin"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))  # tests/ (for _isolation)
from _isolation import isolate  # noqa: E402

setUpModule, tearDownModule = isolate()
from broker_server import BrokerServer, _Handler, build_stamp  # noqa: E402


def write(directory, name, mtime):
    path = pathlib.Path(directory) / name
    path.write_text("x")
    os.utime(path, (mtime, mtime))
    return path


class BuildStamp(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def test_stamp_is_the_newest_source_mtime(self):
        write(self.dir, "a.py", 1000)
        self.assertEqual(build_stamp(self.dir), "b%x" % 1000)

    def test_bumped_by_a_newer_source(self):
        write(self.dir, "a.py", 1000)
        write(self.dir, "b.py", 3000)
        self.assertEqual(build_stamp(self.dir), "b%x" % 3000)

    def test_the_cli_counts_as_a_source(self):
        write(self.dir, "passkey-broker", 9000)
        self.assertEqual(build_stamp(self.dir), "b%x" % 9000)

    def test_non_source_files_are_ignored(self):
        write(self.dir, "a.py", 1000)
        write(self.dir, "notes.txt", 9000)          # newer, but not a source
        self.assertEqual(build_stamp(self.dir), "b%x" % 1000)

    def test_empty_directory_is_stamp_zero(self):
        self.assertEqual(build_stamp(self.dir), "b0")

    def test_default_directory_is_the_bin_dir(self):
        self.assertTrue(build_stamp().startswith("b"))


class PortStability(unittest.TestCase):
    """The baked bridge port has to survive a daemon restart.

    The port is baked into the browser userscript, so a daemon that binds a fresh one on every
    start leaves a live browser talking to nothing — measured here: two restarts in a row moved it
    39039 → 44907 and every passkey ceremony in the running qutebrowser was dead until the script
    was re-rendered AND the browser restarted. Order of precedence: the caller, then
    PASSKEY_BROKER_PORT, then the port used last time — and a port that is taken falls back
    instead of keeping the daemon down.
    """

    class StubBroker:
        store = None

    def setUp(self):
        self.servers = []
        self.addCleanup(lambda: [s.stop() for s in self.servers])
        self.addCleanup(lambda: os.environ.pop(BrokerServer.PORT_ENV, None))

    def server(self, **kwargs):
        srv = BrokerServer(self.StubBroker(), token="test-token", **kwargs)
        self.servers.append(srv)
        return srv

    @staticmethod
    def free_port():
        import socket
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        return port

    def test_the_remembered_port_is_reused_after_a_restart(self):
        first = self.server()
        port = first.start()
        first.stop()
        second = self.server()
        self.assertEqual(second.start(), port, "the baked bridge port must still be right")

    def test_the_environment_wins_over_the_remembered_port(self):
        first = self.server()
        first.start()
        first.stop()
        wanted = self.free_port()
        os.environ[BrokerServer.PORT_ENV] = str(wanted)
        self.assertEqual(self.server().start(), wanted)

    def test_the_caller_wins_over_the_environment(self):
        wanted = self.free_port()
        os.environ[BrokerServer.PORT_ENV] = str(self.free_port())
        self.assertEqual(self.server(port=wanted).start(), wanted)

    def test_a_taken_port_falls_back_instead_of_keeping_the_daemon_down(self):
        import socket
        blocker = socket.socket()
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        self.addCleanup(blocker.close)
        os.environ[BrokerServer.PORT_ENV] = str(blocker.getsockname()[1])
        port = self.server().start()
        self.assertNotEqual(port, blocker.getsockname()[1], "the daemon must still come up")

    def test_a_nonsense_environment_value_is_ignored(self):
        first = self.server()
        remembered = first.start()
        first.stop()
        os.environ[BrokerServer.PORT_ENV] = "not-a-port"
        self.assertEqual(self.server().start(), remembered)


class RequestLog(unittest.TestCase):
    """The journal is the only witness when a page silently does nothing.

    "I clicked the passkey button and nothing happened" has two causes that look identical from
    the outside: the page never asked, or the page asked and the daemon refused. One line per
    request separates them - and it must not carry a secret, so the query string is dropped
    except for the host.
    """

    def line(self, path, command="GET"):
        handler = object.__new__(_Handler)
        handler.path = path
        handler.command = command
        buffer = io.StringIO()
        with contextlib.redirect_stderr(buffer):
            handler.log_request(200)
        return buffer.getvalue().strip()

    def test_a_request_shows_its_route_and_outcome(self):
        self.assertEqual(self.line("/health"), "passkey-broker: GET /health -> 200")

    def test_the_host_is_kept_because_that_is_what_the_bridge_asks(self):
        self.assertEqual(self.line("/has?host=cloud.appwrite.io"),
                         "passkey-broker: GET /has host=cloud.appwrite.io -> 200")

    def test_no_other_query_value_reaches_the_log(self):
        line = self.line("/has?host=discord.com&token=SEKRET")
        self.assertNotIn("SEKRET", line)
        self.assertNotIn("?", line)

    def test_a_broken_query_still_logs_the_route(self):
        self.assertEqual(self.line("/health?%%%"), "passkey-broker: GET /health -> 200")

    def test_an_absurdly_long_host_is_cut(self):
        line = self.line("/has?host=" + "a" * 500)
        self.assertLess(len(line), 140)


if __name__ == "__main__":
    unittest.main()
