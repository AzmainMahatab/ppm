# /// script
# requires-python = ">=3.13"
# dependencies = ["pillow"]
# ///
"""Draws the window's icon, `crates/desktop/assets/ppm.ico`: three applications on a shelf.

Run from the repository root with `uv run tools/make_icon.py`.
"""

from pathlib import Path

from PIL import Image, ImageDraw

SIZES = [16, 20, 24, 32, 40, 48, 64, 96, 128, 256]
# Shapes are drawn this much larger and scaled down, which smooths their edges.
OVERSAMPLING = 8
CABINET = "#0B7A70"
SHELF = "#D7EFEA"
APPS = ["#FFFFFF", "#8FE0D5", "#FFFFFF"]


def draw(size: int) -> Image.Image:
    unit = size * OVERSAMPLING / 32
    image = Image.new("RGBA", (size * OVERSAMPLING,) * 2)
    canvas = ImageDraw.Draw(image)

    def box(left: float, top: float, right: float, bottom: float, radius: float, color: str) -> None:
        canvas.rounded_rectangle(
            (left * unit, top * unit, right * unit - 1, bottom * unit - 1), radius * unit, fill=color
        )

    box(1, 1, 31, 31, 7, CABINET)
    # Books of different heights would read as a library: equal widths, two heights.
    for index, (top, color) in enumerate(zip([12, 8, 12], APPS, strict=True)):
        left = 6 + index * 7
        box(left, top, left + 6, 21, 1.5, color)
    box(5, 22, 27, 25, 1, SHELF)
    return image.resize((size, size), Image.Resampling.LANCZOS)


def main() -> None:
    target = Path("crates/desktop/assets/ppm.ico")
    frames = [draw(size) for size in SIZES]
    frames[-1].save(target, sizes=[(size, size) for size in SIZES], append_images=frames[:-1])


if __name__ == "__main__":
    main()
