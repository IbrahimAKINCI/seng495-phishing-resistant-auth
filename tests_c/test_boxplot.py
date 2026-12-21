"""Box plot numbers, worked out by hand."""
import xml.etree.ElementTree as ET

from harness import boxplot


def test_five_numbers_of_a_box():
    # 1..8: 25th percentile = rank 2, median = (4 + 5) / 2, 75th percentile = rank 6
    assert boxplot.box([8, 1, 7, 2, 6, 3, 5, 4]) == boxplot.Box(1, 2, 4.5, 6, 8)


def test_the_picture_is_valid_svg_with_one_box_and_every_value_per_name():
    root = ET.fromstring(boxplot.svg("t", {"a": [1.0, 2.0, 3.0], "b <2>": [10.0]}))
    tags = [e.tag.split("}")[1] for e in root]
    assert tags.count("rect") == 1 + 2        # background and one box per name
    assert tags.count("circle") == 4          # one dot per value


def test_notes_are_written_under_the_plot_and_in_desc():
    notes = ["Commit: abc1234", "Parameters: " + "x " * 80]
    root = ET.fromstring(boxplot.svg("t", {"a": [1.0, 2.0]}, notes=notes))
    texts = ["".join(e.itertext()) for e in root if e.tag.endswith("text")]
    assert "Commit: abc1234" in texts
    assert any(t.startswith("Parameters:") for t in texts)
    assert "Commit: abc1234" in "".join(e.text for e in root if e.tag.endswith("desc"))
    assert len(wrapped := boxplot.wrap(notes[1])) > 1 and all(len(w) <= 105 for w in wrapped)
