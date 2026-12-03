// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package spans

import (
	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model"
)

func (a *Annotation) ReserveFinding(hash int32) bool {
	a.Lock()
	defer a.Unlock()
	if a.Closed() || len(a.Vulnerabilities)+a.reservationCount >= config.VulnerabilitiesPerRequest {
		return false
	}
	if config.DeduplicationEnabled {
		if a.reservations[hash] > 0 {
			return false
		}
		for _, vuln := range a.Vulnerabilities {
			if vuln.Hash == hash {
				return false
			}
		}
	}
	if a.reservations == nil {
		a.reservations = make(map[int32]int)
	}
	a.reservations[hash]++
	a.reservationCount++
	return true
}

// +checklocks:a.RWMutex
func (a *Annotation) removeReservation(hash int32) bool {
	count := a.reservations[hash]
	if count == 0 {
		return false
	}
	if count == 1 {
		delete(a.reservations, hash)
	} else {
		a.reservations[hash] = count - 1
	}
	a.reservationCount--
	return true
}

func (a *Annotation) CancelFinding(hash int32) {
	a.Lock()
	defer a.Unlock()
	a.removeReservation(hash)
}

func (a *Annotation) CommitFinding(hash int32, vuln model.Vulnerability, sources []model.Source) bool {
	a.Lock()
	defer a.Unlock()
	return a.CommitFindingLocked(hash, vuln, sources)
}

// CommitFindingLocked requires the annotation write lock.
// +checklocks:a.RWMutex
func (a *Annotation) CommitFindingLocked(hash int32, vuln model.Vulnerability, sources []model.Source) bool {
	if !a.removeReservation(hash) {
		return false
	}
	if a.Closed() {
		telemetry.DroppedReport.Add(1)
		return false
	}
	return a.AddTaintedVulnerability(vuln, sources)
}
