package core

// portInUseError is why a proxy-mode start stops when another socket holds the
// address: the caller reads it as the reason of the failed start, with the
// address that was asked for.
type portInUseError struct{ address string }

func (e *portInUseError) Error() string { return "port in use: " + e.address }
