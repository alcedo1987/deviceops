package jarvisquery

import "errors"

var ErrResultTooLarge = errors.New("dataset query result exceeds its size limit")
