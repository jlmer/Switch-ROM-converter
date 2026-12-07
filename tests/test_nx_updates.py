from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import Mock, patch

from nxconvert.errors import ConversionCancelled, ConversionError, NxConvertError
from nxconvert.gui_workflow import Job, RunOptions, resolve_jobs, run_jobs
from nxconvert.nx_output import update_nx_archive


class NxUpdateTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.source = self.root / "game.nx"
        self.source.write_bytes(b"original")
        self.output = self.root / "game-updated.nx"
        self.update = self.root / "patch.dnsp"
        self.update.write_bytes(b"patch")
        self.cancel = Event()

    def update_archive(self, *, overwrite=True, progress=lambda _: None):
        return update_nx_archive(
            self.source, (self.update,), self.output, overwrite=overwrite, cancel=self.cancel,
            phase=lambda _: None, log=lambda _: None, progress=progress,
        )

    def assert_original_and_output(self):
        self.assertEqual(self.source.read_bytes(), b"original")
        self.assertEqual(self.output.read_bytes(), b"previous output")
        self.assertEqual(set(self.root.iterdir()), {self.source, self.update, self.output})

    def test_refuses_to_replace_an_existing_copy_without_approval(self):
        self.output.write_bytes(b"previous output")
        with patch("nxconvert.nx_output._run_writer") as writer:
            with self.assertRaisesRegex(ConversionError, "Output already exists"):
                self.update_archive(overwrite=False)
        writer.assert_not_called()
        self.assert_original_and_output()

    def test_cancellation_during_copy_does_not_publish(self):
        self.output.write_bytes(b"previous output")
        with self.assertRaises(ConversionCancelled):
            self.update_archive(progress=lambda _: self.cancel.set())
        self.assert_original_and_output()

    def test_failed_verification_preserves_the_previous_copy(self):
        self.output.write_bytes(b"previous output")

        def writer(args, *_):
            if args[0] == "add":
                args[1].write_bytes(b"modified archive")
            else:
                raise ConversionError("verification failed")

        with patch("nxconvert.nx_output._run_writer", side_effect=writer):
            with self.assertRaisesRegex(ConversionError, "verification failed"):
                self.update_archive()
        self.assert_original_and_output()

    def test_ambiguous_matching_archives_do_not_receive_the_same_update(self):
        base = frozenset({("base", "0100000000010000")})
        update = frozenset({("update", "0100000000010000")})
        jobs = [
            Job(self.source, "game", self.root, native_content=base),
            Job(self.root / "another.nx", "game", self.root, native_content=base),
            Job(self.update, "game", self.root, native_content=update),
        ]
        options = RunOptions(None, None)
        confirm = Mock()
        self.output.write_bytes(b"previous output")

        plan = resolve_jobs(jobs, options)
        with patch("nxconvert.gui_workflow.update_nx_archive") as writer:
            result = run_jobs(plan, options, self.cancel, lambda _: None, confirm_overwrite=confirm)

        self.assertEqual(len(result.failures), 3)
        self.assertIn("exactly one matching", result.failures[-1][1])
        self.assertEqual(result.outputs, [])
        confirm.assert_not_called()
        writer.assert_not_called()
        self.assert_original_and_output()

    def test_invalid_archive_is_reported_without_invoking_the_writer(self):
        options = RunOptions(None, None)
        plan = resolve_jobs([Job(self.source, "game", self.root)], options)
        with patch("nxconvert.gui_workflow.update_nx_archive") as writer:
            result = run_jobs(plan, options, self.cancel, lambda _: None)
        self.assertEqual(result.outputs, [])
        self.assertIn("valid NX archive", result.failures[0][1])
        writer.assert_not_called()

    def test_planner_protects_a_queued_input_with_same_portable_name(self):
        plan = [
            Job(self.source, "game", self.root, native_content=frozenset({("base", "a")})),
            Job(self.update, "game", self.root, native_content=frozenset({("update", "a")})),
            Job(self.root / "GAME-UPDATED.NX", "game", self.root, native_content=frozenset({("base", "b")})),
        ]
        with self.assertRaisesRegex(NxConvertError, "replace another input"):
            resolve_jobs(plan, RunOptions(None, None))

    def test_overwrite_approval_excludes_outputs_that_appear_after_the_prompt(self):
        first = Job(self.root / "first.dnsp", "game", self.root)
        second = Job(self.root / "second.dnsp", "game", self.root)
        first.output.write_bytes(b"old")
        options = RunOptions(None, None)

        def confirm(paths):
            self.assertEqual(paths, [first.output])
            second.output.write_bytes(b"created during confirmation")
            return True

        def writer(args, *_):
            dest = args[-1]
            dest.write_bytes(b"new archive")

        with patch("nxconvert.nx_output._run_writer", side_effect=writer):
            result = run_jobs(resolve_jobs([first, second], options), options, self.cancel, lambda _: None,
                              confirm_overwrite=confirm)

        self.assertEqual(result.outputs, [first.output])
        self.assertEqual(result.failures[0][0], second.source)
        self.assertEqual(first.output.read_bytes(), b"new archive")
        self.assertEqual(second.output.read_bytes(), b"created during confirmation")
