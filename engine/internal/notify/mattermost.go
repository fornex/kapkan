package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/kapkan-io/kapkan/internal/config"
	"github.com/kapkan-io/kapkan/internal/engine"
	"github.com/kapkan-io/kapkan/internal/mitigate"
)

// Mattermost incoming webhooks render a message attachment as a card: a
// colored status bar, a title, fields laid out in two columns, a footer and
// a timestamp. The Slack channel sends one mrkdwn paragraph instead, which a
// Mattermost channel shows as unstructured text.

// Card colors: red for a live attack start, amber for a dry-run start or a
// rejected ban, green once the attack ends, blue for an ordinary update
// notice (red for a security update).
const (
	mmRed   = "#D00000"
	mmAmber = "#E8A200"
	mmGreen = "#2E9E44"
	mmBlue  = "#1E6FD9"
)

type mmMessage struct {
	Channel     string         `json:"channel,omitempty"`
	Username    string         `json:"username,omitempty"`
	Attachments []mmAttachment `json:"attachments"`
}

type mmAttachment struct {
	// Fallback is the plain-text summary push notifications and clients
	// without attachment support show.
	Fallback  string    `json:"fallback"`
	Color     string    `json:"color"`
	Title     string    `json:"title"`
	TitleLink string    `json:"title_link,omitempty"`
	Text      string    `json:"text,omitempty"`
	Fields    []mmField `json:"fields,omitempty"`
	Footer    string    `json:"footer,omitempty"`
	TS        int64     `json:"ts,omitempty"`
}

type mmField struct {
	Title string `json:"title"`
	Value string `json:"value"`
	Short bool   `json:"short"`
}

// sendMattermost posts the payload to a Mattermost incoming webhook as one
// attachment card.
func (n *Notifier) sendMattermost(ctx context.Context, mc config.Mattermost, p Payload) {
	host, _ := os.Hostname()
	body, err := json.Marshal(formatMattermost(mc, p, host))
	if err != nil {
		n.recordResult("mattermost", err)
		return
	}
	n.recordResult("mattermost", n.post(ctx, mc.WebhookURL, "application/json", body))
}

// formatMattermost builds the webhook body. host names the sender in the
// default footer.
func formatMattermost(mc config.Mattermost, p Payload, host string) mmMessage {
	a := mattermostCard(p)
	a.Footer = mc.Footer
	if a.Footer == "" {
		a.Footer = "kapkan"
		if host != "" {
			a.Footer += " · " + host
		}
	}
	if !p.At.IsZero() {
		a.TS = p.At.Unix()
	}
	return mmMessage{Channel: mc.Channel, Username: mc.Username, Attachments: []mmAttachment{a}}
}

func mattermostCard(p Payload) mmAttachment {
	if p.Event == "update_available" {
		a := mmAttachment{Color: mmBlue, Title: "kapkan: Update available", TitleLink: p.ReleaseURL}
		if p.Security {
			a.Color, a.Title = mmRed, "kapkan: Security update available"
		}
		a.Fields = []mmField{
			{Title: "Current", Value: mmCode(p.CurrentVersion), Short: true},
			{Title: "Latest", Value: mmCode(p.LatestVersion), Short: true},
		}
		a.Fallback = fmt.Sprintf("%s: %s → %s", a.Title, p.CurrentVersion, p.LatestVersion)
		return a
	}

	verb := "STARTED"
	if p.Event == "attack_ended" {
		verb = "ENDED"
	}
	mode := "LIVE"
	if p.DryRun {
		mode = "DRY-RUN"
	}
	a := mmAttachment{Title: fmt.Sprintf("DDoS attack %s [%s]", verb, mode), TitleLink: p.AttackURL}
	if p.Direction == "outgoing" {
		a.Title += " [OUTGOING]"
		a.Text = "The host is attacking others (likely compromised)."
	}
	switch {
	case p.Event == "attack_ended":
		a.Color = mmGreen
	case p.DryRun || p.BanState == string(mitigate.BanRejected):
		a.Color = mmAmber
	default:
		a.Color = mmRed
	}

	target := p.Target
	if p.Scope == "group" {
		target = "hostgroup " + p.Group
		a.Fields = append(a.Fields, mmField{Title: "Target", Value: "hostgroup " + mmCode(p.Group) + " (total traffic)", Short: true})
	} else {
		a.Fields = append(a.Fields, mmField{Title: "Target", Value: mmCode(p.Target), Short: true})
		if p.Group != "" && p.Group != "global" {
			a.Fields = append(a.Fields, mmField{Title: "Group", Value: mmCode(p.Group), Short: true})
		}
	}
	a.Fallback = fmt.Sprintf("%s: %s", a.Title, target)

	if p.Direction != "" {
		a.Fields = append(a.Fields, mmField{Title: "Direction", Value: mmCode(p.Direction), Short: true})
	}
	if c := classificationText(p.Classification); c != "" {
		a.Fields = append(a.Fields, mmField{Title: "Attack type", Value: c, Short: true})
	}
	if s := p.Sample; s != nil && len(s.Protocols) > 0 {
		a.Fields = append(a.Fields, mmField{Title: "Protocol", Value: mmCode(s.Protocols[0].Key), Short: true})
	}
	if p.Metric != "" {
		a.Fields = append(a.Fields, mmField{Title: "Trigger",
			Value: fmt.Sprintf("%s = %.0f (threshold %.0f)", mmCode(p.Metric), p.Rate, p.Threshold), Short: true})
	}
	a.Fields = append(a.Fields, mmField{Title: "Rates",
		Value: fmt.Sprintf("%.0f pps / %.1f Mbps / %.0f fps", p.PPS, p.Mbps, p.FlowsPerSec), Short: true})
	a.Fields = append(a.Fields, sampleFields(p.Sample)...)
	if p.BanState != "" {
		ban := mmCode(p.BanState)
		if p.Method != "" {
			ban += " · " + mmCode(p.Method)
		}
		a.Fields = append(a.Fields, mmField{Title: "Ban", Value: ban, Short: true})
	}
	if p.Route != "" {
		// The route carries the prefix, next-hop and community (or the rules)
		// and is too long for half a card.
		a.Fields = append(a.Fields, mmField{Title: "Route", Value: mmCode(p.Route)})
	}
	return a
}

// sampleFields renders the attack sample's dominant sources, source AS and
// ports as card fields.
func sampleFields(s *engine.AttackSample) []mmField {
	if s == nil {
		return nil
	}
	var out []mmField
	if len(s.TopSources) > 0 {
		srcs := s.TopSources
		if len(srcs) > 3 {
			srcs = srcs[:3]
		}
		keys := make([]string, len(srcs))
		for i, c := range srcs {
			keys[i] = mmCode(c.Key)
		}
		out = append(out, mmField{Title: "Top sources", Value: strings.Join(keys, ", "), Short: true})
	}
	if len(s.TopASNs) > 0 {
		out = append(out, mmField{Title: "Top source AS", Value: mmCode(s.TopASNs[0].Key), Short: true})
	}
	if len(s.TopSrcPorts) > 0 {
		out = append(out, mmField{Title: "Top src port", Value: mmCode(s.TopSrcPorts[0].Key), Short: true})
	}
	if len(s.TopDstPorts) > 0 {
		out = append(out, mmField{Title: "Top dst port", Value: mmCode(s.TopDstPorts[0].Key), Short: true})
	}
	return out
}

// mmCode renders v as an inline code span, so Mattermost shows it verbatim:
// no markdown, links or mentions inside it. A backtick would close the span
// and a blank line would end it, so both are replaced.
func mmCode(v string) string {
	if v == "" {
		return ""
	}
	return "`" + mmCodeEscaper.Replace(v) + "`"
}

var mmCodeEscaper = strings.NewReplacer("`", "'", "\r", " ", "\n", " ")
