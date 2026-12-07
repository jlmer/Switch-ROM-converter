import unittest

from nxconvert.gui_workflow import UiEvent, UiEventBuffer


class UiEventBufferTest(unittest.TestCase):
    def test_coalesces_progress_without_crossing_job_boundaries(self):
        events = UiEventBuffer()
        start = UiEvent("job_start")
        extract = UiEvent("extract", {"percent": 100})
        phase = UiEvent("phase", {"name": "Decrypting and validating"})
        progress = UiEvent("progress", {"percent": 95})
        done = UiEvent("job_done")
        for event in (start, UiEvent("extract", {"percent": 10}), extract, phase,
                      UiEvent("progress", {"percent": 40}), progress, done):
            events.put(event)

        self.assertEqual([events.pop() for _ in range(5)], [start, extract, phase, progress, done])
        self.assertIsNone(events.pop())
