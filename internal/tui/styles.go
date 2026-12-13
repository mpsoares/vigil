package tui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/mpsoares/vigil/internal/model"
)

type theme struct {
	noColor bool

	title       lipgloss.Style
	subtitle    lipgloss.Style
	box         lipgloss.Style
	activeRow   lipgloss.Style
	headerRow   lipgloss.Style
	dim         lipgloss.Style
	accent      lipgloss.Style
	warn        lipgloss.Style
	ok          lipgloss.Style
	err         lipgloss.Style
	chipActive  lipgloss.Style
	chipOff     lipgloss.Style
	button      lipgloss.Style
	buttonFocus lipgloss.Style

	sevCrit lipgloss.Style
	sevHigh lipgloss.Style
	sevMed  lipgloss.Style
	sevLow  lipgloss.Style
	sevUnk  lipgloss.Style
}

func newTheme(noColor bool) theme {
	if noColor {
		plain := lipgloss.NewStyle()
		bold := lipgloss.NewStyle().Bold(true)
		rev := lipgloss.NewStyle().Reverse(true)
		return theme{
			noColor:     true,
			title:       bold,
			subtitle:    plain,
			box:         lipgloss.NewStyle().Border(lipgloss.NormalBorder()).Padding(0, 1),
			activeRow:   rev,
			headerRow:   bold,
			dim:         plain,
			accent:      bold,
			warn:        bold,
			ok:          bold,
			err:         bold,
			chipActive:  rev,
			chipOff:     plain,
			button:      lipgloss.NewStyle().Padding(0, 1),
			buttonFocus: rev.Padding(0, 1),
			sevCrit:     bold,
			sevHigh:     bold,
			sevMed:      plain,
			sevLow:      plain,
			sevUnk:      plain,
		}
	}

	return theme{
		title:       lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#24CBB6")),
		subtitle:    lipgloss.NewStyle().Foreground(lipgloss.Color("245")),
		box:         lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("#24CBB6")).Padding(0, 1),
		activeRow:   lipgloss.NewStyle().Bold(true).Background(lipgloss.Color("237")).Foreground(lipgloss.Color("231")),
		headerRow:   lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("111")),
		dim:         lipgloss.NewStyle().Foreground(lipgloss.Color("244")),
		accent:      lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#24CBB6")),
		warn:        lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("214")),
		ok:          lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("42")),
		err:         lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("196")),
		chipActive:  lipgloss.NewStyle().Bold(true).Background(lipgloss.Color("62")).Foreground(lipgloss.Color("231")).Padding(0, 1),
		chipOff:     lipgloss.NewStyle().Foreground(lipgloss.Color("245")).Background(lipgloss.Color("236")).Padding(0, 1),
		button:      lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("252")).Background(lipgloss.Color("238")).Padding(0, 2),
		buttonFocus: lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("231")).Background(lipgloss.Color("62")).Padding(0, 2),

		sevCrit: lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("196")),
		sevHigh: lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("208")),
		sevMed:  lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("220")),
		sevLow:  lipgloss.NewStyle().Foreground(lipgloss.Color("45")),
		sevUnk:  lipgloss.NewStyle().Foreground(lipgloss.Color("245")),
	}
}

func (t theme) styleSeverity(sev model.SeverityLevel, text string) string {
	switch sev {
	case model.SeverityCritical:
		return t.sevCrit.Render(text)
	case model.SeverityHigh:
		return t.sevHigh.Render(text)
	case model.SeverityMedium:
		return t.sevMed.Render(text)
	case model.SeverityLow:
		return t.sevLow.Render(text)
	default:
		return t.sevUnk.Render(text)
	}
}

func (t theme) styleStatus(status string) string {
	switch strings.ToLower(status) {
	case "complete", "pass":
		return t.ok.Render(status)
	case "partial":
		return t.warn.Render(status)
	case "failed", "fail":
		return t.err.Render(status)
	default:
		return t.dim.Render(status)
	}
}
