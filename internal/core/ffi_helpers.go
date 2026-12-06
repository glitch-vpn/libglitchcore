package core

func runFFICall[T any](fn func() T) T {
	inFFICall.Add(1)
	defer inFFICall.Add(-1)
	return fn()
}
