// Package updatectx carries optional panel information across an update.
package updatectx

import "context"

type key struct{}
type panel struct {
	chatID, messageID int64
	progress          func(string)
}

// With attaches the originating panel and an optional synchronous progress callback.
func With(ctx context.Context, chatID, messageID int64, progress func(string)) context.Context {
	return context.WithValue(ctx, key{}, panel{chatID, messageID, progress})
}

// Panel returns the target for a completion notice, or zeros if incomplete.
func Panel(ctx context.Context) (chatID, messageID int64) {
	p, _ := ctx.Value(key{}).(panel)
	if p.chatID == 0 || p.messageID <= 0 {
		return 0, 0
	}
	return p.chatID, p.messageID
}

// Report sends a plain-text stage description when a callback is present.
func Report(ctx context.Context, stage string) {
	if p, ok := ctx.Value(key{}).(panel); ok && p.progress != nil {
		p.progress(stage)
	}
}
