package metrics

import "math"

// Accuracy is a confusion matrix for "is this event an attack?".
type Accuracy struct {
	TP int `json:"tp"`
	FP int `json:"fp"`
	FN int `json:"fn"`
	TN int `json:"tn"`
}

// Add records one prediction against ground truth.
func (a *Accuracy) Add(predicted, actual bool) {
	switch {
	case predicted && actual:
		a.TP++
	case predicted && !actual:
		a.FP++
	case !predicted && actual:
		a.FN++
	default:
		a.TN++
	}
}

// Merge adds the counts of another matrix.
func (a *Accuracy) Merge(b Accuracy) {
	a.TP += b.TP
	a.FP += b.FP
	a.FN += b.FN
	a.TN += b.TN
}

// Total returns the number of classified events.
func (a Accuracy) Total() int { return a.TP + a.FP + a.FN + a.TN }

// Labelled returns the number of events with ground truth.
func (a Accuracy) Labelled() int { return a.TP + a.FP + a.FN + a.TN }

// Precision is TP / (TP + FP). Zero when nothing was predicted.
func (a Accuracy) Precision() float64 { return ratio(a.TP, a.TP+a.FP) }

// Recall is TP / (TP + FN). Zero when there are no actual attacks.
func (a Accuracy) Recall() float64 { return ratio(a.TP, a.TP+a.FN) }

// F1 is the harmonic mean of precision and recall.
func (a Accuracy) F1() float64 {
	p, r := a.Precision(), a.Recall()
	if p+r == 0 {
		return 0
	}
	return 2 * p * r / (p + r)
}

// Accuracy is the fraction of correct predictions (TP + TN) / total.
func (a Accuracy) Accuracy() float64 { return ratio(a.TP+a.TN, a.Total()) }

// FalsePositiveRate is FP / (FP + TN). Zero when there are no benign events.
func (a Accuracy) FalsePositiveRate() float64 { return ratio(a.FP, a.FP+a.TN) }

func ratio(num, den int) float64 {
	if den == 0 {
		return 0
	}
	return float64(num) / float64(den)
}

// Round rounds a metric to 4 decimal places for stable output and tests.
func Round(v float64) float64 { return math.Round(v*10000) / 10000 }
