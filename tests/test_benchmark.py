import csv
from io import StringIO
import json

import pytest

from benchmark import measure, save_results


def test_measurements_and_exports_describe_the_same_run(tmp_path):
    rows = measure(2)
    assert len(rows) == 7
    assert [row["samples"] for row in rows] == [2, 2, 1, 2, 2, 2, 2]
    for row in rows:
        assert 0 < row["min_milliseconds"] <= row["mean_milliseconds"] <= row["max_milliseconds"]
    directory = save_results(rows, tmp_path)
    assert json.loads((directory / "benchmark.json").read_bytes()) == rows
    csv_rows = list(csv.DictReader(StringIO((directory / "benchmark.csv").read_text())))
    assert csv_rows == [{key: str(value) for key, value in row.items()} for row in rows]
    assert (directory / "benchmark.png").read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
    with pytest.raises(ValueError):
        measure(0)
