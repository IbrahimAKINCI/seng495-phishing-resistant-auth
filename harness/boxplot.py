"""Box plots as SVG files, with the standard library only (Section 7.2).

Box: 25th to 75th percentile (nearest rank, as in harness.stats), line in the box: median,
whiskers: smallest and largest value. Every measured value is also drawn as a dot, so no
run is hidden."""
from dataclasses import dataclass
from html import escape

from . import stats

WIDTH, ROW, LEFT, RIGHT, TOP, BOTTOM = 760, 56, 160, 30, 40, 40


@dataclass(frozen=True)
class Box:
    low: float
    q1: float
    median: float
    q3: float
    high: float


def box(values: list[float]) -> Box:
    return Box(min(values), stats.percentile(values, 25), stats.median(values),
               stats.percentile(values, 75), max(values))


def wrap(text: str, width: int = 105) -> list[str]:
    """Break a long line at spaces, so notes fit under the plot."""
    lines, current = [], ""
    for word in text.split(" "):
        if current and len(current) + 1 + len(word) > width:
            lines.append(current)
            current = word
        else:
            current = f"{current} {word}".strip()
    return lines + [current]


def svg(title: str, samples: dict[str, list[float]], unit: str = "ms", notes: list[str] = ()) -> str:
    """One horizontal box per name, all on the same axis, which starts at zero.
    `notes` (commit, machine, parameters; NFR-5) are written under the plot and in <desc>."""
    top_value = max(max(v) for v in samples.values()) or 1.0
    plot = WIDTH - LEFT - RIGHT

    def x(value: float) -> str:
        return f"{LEFT + plot * value / top_value:.1f}"

    note_lines = [part for note in notes for part in wrap(note)]
    height = TOP + ROW * len(samples) + BOTTOM + 16 * len(note_lines)
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{height}" '
           f'font-family="sans-serif" font-size="13">',
           f'<desc>{escape(" | ".join(notes))}</desc>',
           f'<rect width="{WIDTH}" height="{height}" fill="white"/>',
           f'<text x="{LEFT}" y="22" font-size="15">{escape(title)}</text>']
    axis = TOP + ROW * len(samples) + 6
    for i in range(6):
        value = top_value * i / 5
        out.append(f'<line x1="{x(value)}" y1="{TOP}" x2="{x(value)}" y2="{axis}" stroke="#ddd"/>')
        out.append(f'<text x="{x(value)}" y="{axis + 18}" text-anchor="middle">{value:.0f} {unit}</text>')
    for i, (name, values) in enumerate(samples.items()):
        b, mid = box(values), TOP + ROW * i + ROW // 2
        out += [f'<text x="{LEFT - 10}" y="{mid + 4}" text-anchor="end">{escape(name)}</text>',
                f'<line x1="{x(b.low)}" y1="{mid}" x2="{x(b.high)}" y2="{mid}" stroke="black"/>',
                f'<rect x="{x(b.q1)}" y="{mid - 14}" width="{plot * (b.q3 - b.q1) / top_value:.1f}" height="28" '
                f'fill="#cfe0f5" stroke="black"/>',
                f'<line x1="{x(b.median)}" y1="{mid - 14}" x2="{x(b.median)}" y2="{mid + 14}" '
                f'stroke="black" stroke-width="3"/>']
        out += [f'<circle cx="{x(v)}" cy="{mid + 20}" r="2" fill="#555"/>' for v in values]
    first_note = TOP + ROW * len(samples) + BOTTOM
    out += [f'<text x="{LEFT - 140}" y="{first_note + 16 * i}" font-size="11" fill="#444">{escape(line)}</text>'
            for i, line in enumerate(note_lines)]
    out.append("</svg>")
    return "\n".join(out) + "\n"
