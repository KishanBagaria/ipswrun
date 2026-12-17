// menubar <png>: whether a picture of the desktop has its menu bar drawn: the menus of the
// application in front at its left (the Apple menu, Finder's File, Edit and the rest) and the
// status items at its right (the clock), as white text. It counts the near-white pixels of the
// bar's top 30 of 1080 rows in its left and right four tenths, and exits 1, saying so, when
// either has fewer than desktop.sh's runs with a drawn bar have (some 700 at the left and 60 at
// the right, of a 1920 by 1080 picture), where an empty bar has none, or when either is more
// white than text on the bar is (a quarter of it: a drawn bar's left is some 3%), where the top
// of the picture is a white surface.
package main

import (
	"fmt"
	"image/png"
	"os"
)

// The fewest near-white pixels, per million of the part looked at, that a drawn part has, and
// the most.
const leftLeast, rightLeast, most = 100 * 1_000_000 / (768 * 30), 20 * 1_000_000 / (768 * 30), 250_000

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: menubar <png>")
		os.Exit(2)
	}
	f, err := os.Open(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	img, err := png.Decode(f)
	f.Close()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	b := img.Bounds()
	rows := 30 * b.Dy() / 1080
	white := func(x0, x1 int) int {
		n := 0
		for y := b.Min.Y; y < b.Min.Y+rows; y++ {
			for x := x0; x < x1; x++ {
				r, g, bl, _ := img.At(x, y).RGBA()
				if r > 0xE000 && g > 0xE000 && bl > 0xE000 {
					n++
				}
			}
		}
		return n
	}
	w := b.Dx()
	part := (w * 4 / 10) * rows
	left, right := white(b.Min.X, b.Min.X+w*4/10), white(b.Max.X-w*4/10, b.Max.X)
	fmt.Printf("menu bar: %d near-white pixels at the left, %d at the right\n", left, right)
	if part == 0 || left*1_000_000/part < leftLeast {
		fmt.Println("the menu bar has no application's menus")
		os.Exit(1)
	}
	if left*1_000_000/part > most || right*1_000_000/part > most {
		fmt.Println("the top of the picture is white, not text on a menu bar")
		os.Exit(1)
	}
	if right*1_000_000/part < rightLeast {
		fmt.Println("the menu bar has no status items")
		os.Exit(1)
	}
}
