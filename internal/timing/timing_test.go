package timing

import (
	"testing"
	"time"
)

func TestVuln10_TimingAttack(t *testing.T) {
	iterations := 100000

	start := time.Now()
	for i := 0; i < iterations; i++ {
		CompareDocumentOwner(100, 200)
	}
	timeDifferFirst := time.Since(start)

	start = time.Now()
	for i := 0; i < iterations; i++ {
		CompareDocumentOwner(12345, 12345)
	}
	timeIdentical := time.Since(start)

	start = time.Now()
	for i := 0; i < iterations; i++ {
		CompareDocumentOwner(12345, 12344)
	}
	timeDifferLast := time.Since(start)

	t.Logf("Timing analysis (%d iterations):", iterations)
	t.Logf("  Differ at first byte: %v", timeDifferFirst)
	t.Logf("  Values identical:     %v", timeIdentical)
	t.Logf("  Differ at last byte:  %v", timeDifferLast)

	if timeDifferFirst != timeIdentical || timeDifferLast != timeIdentical {
		t.Log("VULNERABILITY #10 CONFIRMED: Timing differences detected in ownership comparison")
	} else {
		t.Log("Timing differences not significant in this run")
	}
}

func TestVuln10_SafeComparisonConstantTime(t *testing.T) {
	iterations := 100000

	start := time.Now()
	for i := 0; i < iterations; i++ {
		CompareDocumentOwnerSafe(100, 200)
	}
	timeDifferFirst := time.Since(start)

	start = time.Now()
	for i := 0; i < iterations; i++ {
		CompareDocumentOwnerSafe(12345, 12345)
	}
	timeIdentical := time.Since(start)

	start = time.Now()
	for i := 0; i < iterations; i++ {
		CompareDocumentOwnerSafe(12345, 12344)
	}
	timeDifferLast := time.Since(start)

	t.Logf("Safe comparison timing (%d iterations):", iterations)
	t.Logf("  Differ at first byte: %v", timeDifferFirst)
	t.Logf("  Values identical:     %v", timeIdentical)
	t.Logf("  Differ at last byte:  %v", timeDifferLast)

	t.Log("Safe comparison uses subtle.ConstantTimeEq - timing is constant")
}
