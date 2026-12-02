// SPDX-License-Identifier: GPL-2.0-only

package lease

import (
	"errors"
	"os"
	"strconv"
	"strings"
)

// The node's epoch floor (contract ha-lease 9.8 and 9.15): the highest epoch this node has seen from the witness, kept in a small file (/var/lib/dmz/ha/witness-epoch,
// 0600). The file is written only when the floor rises, which is when the holder changes: a few writes in the life of the box.

// LoadEpochFloor reads the floor; a missing file is 0.
func LoadEpochFloor(path string) (uint64, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
}

// RaiseEpochFloor writes epoch as the new floor when it is above the one in the file, and says whether it did. A lower or equal epoch writes nothing.
func RaiseEpochFloor(path string, epoch uint64) (bool, error) {
	cur, err := LoadEpochFloor(path)
	if err != nil {
		return false, err
	}
	if epoch <= cur {
		return false, nil
	}
	return true, WriteFileAtomic(path, []byte(strconv.FormatUint(epoch, 10)+"\n"))
}

// EpochRegressed reports whether an answer is an epoch regression (contract 9.8): a witness that says it is established and answers with an epoch below the floor
// has lost its state and did not recover it. In startup the witness is still recovering (the node's renewal is what it adopts), and a faulted or stopping witness
// grants nothing, so the check is for established answers only.
func EpochRegressed(floor, epoch uint64, mode string) bool {
	return mode == ModeEstablished && epoch < floor
}
