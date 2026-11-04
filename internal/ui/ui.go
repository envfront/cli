// Package ui holds terminal prompts and colors.
package ui

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/term"
)

// UI wraps streams; In may be a terminal or a pipe.
type UI struct {
	In      io.Reader
	Out     io.Writer
	Err     io.Writer
	NoColor bool
	reader  *bufio.Reader
}

func New(in io.Reader, out, errw io.Writer) *UI {
	return &UI{In: in, Out: out, Err: errw}
}

func (u *UI) rd() *bufio.Reader {
	if u.reader == nil {
		u.reader = bufio.NewReader(u.In)
	}
	return u.reader
}

// IsTerminal reports whether In is an interactive terminal.
func (u *UI) IsTerminal() bool {
	f, ok := u.In.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// Line reads one trimmed line.
func (u *UI) Line(prompt string) (string, error) {
	fmt.Fprint(u.Err, prompt)
	s, err := u.rd().ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && s != "") {
		if errors.Is(err, io.EOF) {
			return "", errors.New("no input (non-interactive)")
		}
		return "", err
	}
	return strings.TrimSpace(s), nil
}

// Password reads without echo on a terminal, or a plain line otherwise.
func (u *UI) Password(prompt string) (string, error) {
	if f, ok := u.In.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(u.Err, prompt)
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(u.Err)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	return u.Line(prompt)
}

// Confirm asks y/N.
func (u *UI) Confirm(prompt string) (bool, error) {
	s, err := u.Line(prompt + " [y/N] ")
	if err != nil {
		return false, err
	}
	s = strings.ToLower(s)
	return s == "y" || s == "yes", nil
}

// Select prints numbered items and returns the chosen index.
func (u *UI) Select(prompt string, items []string) (int, error) {
	if len(items) == 0 {
		return -1, errors.New("nothing to select")
	}
	if len(items) == 1 {
		fmt.Fprintf(u.Err, "%s: %s\n", prompt, items[0])
		return 0, nil
	}
	for i, it := range items {
		fmt.Fprintf(u.Err, "  %d) %s\n", i+1, it)
	}
	for {
		s, err := u.Line(fmt.Sprintf("%s [1-%d]: ", prompt, len(items)))
		if err != nil {
			return -1, err
		}
		n, err := strconv.Atoi(s)
		if err == nil && n >= 1 && n <= len(items) {
			return n - 1, nil
		}
		fmt.Fprintln(u.Err, "invalid choice")
	}
}

func (u *UI) color(code, s string) string {
	if u.NoColor {
		return s
	}
	if f, ok := u.Out.(*os.File); ok && !term.IsTerminal(int(f.Fd())) {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (u *UI) Green(s string) string  { return u.color("32", s) }
func (u *UI) Red(s string) string    { return u.color("31", s) }
func (u *UI) Yellow(s string) string { return u.color("33", s) }
func (u *UI) Bold(s string) string   { return u.color("1", s) }
