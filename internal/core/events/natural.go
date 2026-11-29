package events

import "github.com/buildbetter-app/plugs/internal/core/model"

// CompareNatural compares event positions in the complete model domain.
func CompareNatural(a, b model.Natural) (int, error) { return a.Compare(b) }

func equalNatural(a, b model.Natural) bool {
	c, err := CompareNatural(a, b)
	return err == nil && c == 0
}

func eventPosition(p Position) model.EventPosition {
	return model.EventPosition{Incarnation: p.Incarnation, Revision: p.Revision, Index: p.Index}
}

func PositionOf(e model.Event) Position {
	var p model.EventPosition
	if e.Durable != nil {
		p = e.Durable.EventPosition
	} else if e.Control != nil {
		p = e.Control.EventPosition
	}
	return Position{Incarnation: p.Incarnation, Revision: p.Revision, Index: p.Index}
}
