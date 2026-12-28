// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package store

import (
	"context"
	"fmt"

	"cloud.google.com/go/firestore"
	"github.com/fkcurrie/utba-swarmmap/models"
	"google.golang.org/api/iterator"
)

const swarmAggregatesCollection = "swarm_aggregates"

// AggregateStorer manages zero-PII regional/world swarm count rollups.
type AggregateStorer interface {
	IncrementSwarmAggregate(ctx context.Context, day, geohash4, field string) error
	ListSwarmAggregates(ctx context.Context, sinceDay string) ([]models.SwarmAggregateCell, error)
}

// IncrementSwarmAggregate atomically increments "reported" or "captured" on a coarse geohash-4 cell.
func (s *Store) IncrementSwarmAggregate(ctx context.Context, day, geohash4, field string) error {
	if field != "reported" && field != "captured" {
		return fmt.Errorf("invalid aggregate field %q", field)
	}
	if day == "" || len(geohash4) != 4 {
		return fmt.Errorf("day and precision-4 geohash are required")
	}
	docID := fmt.Sprintf("%s_%s", day, geohash4)
	_, err := s.FirestoreClient.Collection(swarmAggregatesCollection).Doc(docID).Set(ctx, map[string]interface{}{
		"day":      day,
		"geohash4": geohash4,
		field:      firestore.Increment(1),
	}, firestore.MergeAll)
	return err
}

// ListSwarmAggregates returns coarse cells since sinceDay (inclusive, YYYY-MM-DD).
func (s *Store) ListSwarmAggregates(ctx context.Context, sinceDay string) ([]models.SwarmAggregateCell, error) {
	iter := s.FirestoreClient.Collection(swarmAggregatesCollection).Where("day", ">=", sinceDay).Documents(ctx)
	defer iter.Stop()

	out := []models.SwarmAggregateCell{}
	for {
		doc, err := iter.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("failed to iterate swarm aggregates: %w", err)
		}
		var cell models.SwarmAggregateCell
		if err := doc.DataTo(&cell); err != nil {
			continue
		}
		out = append(out, cell)
	}
	return out, nil
}
