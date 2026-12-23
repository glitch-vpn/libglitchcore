//go:build android

package core

/*
#include <dlfcn.h>
#include <stdint.h>

// Relax fdsan from FATAL to WARN_ALWAYS (level 2; API 29+). The tun2socks
// variant double-closes the TUN fd (engine.Stop's FD.Close, then gvisor
// stack.Close -> nic.remove -> FD.Close again); between the two the kernel
// recycles the fd for a graphics fence, so the second close trips fdsan and
// aborts. The relaxation applies to every Android build.
static void relax_fdsan() {
    typedef int (*set_error_level_fn)(int);
    set_error_level_fn fn = (set_error_level_fn)dlsym(RTLD_DEFAULT,
        "android_fdsan_set_error_level");
    if (fn) {
        fn(2);
    }
}
*/
import "C"

// No asset-dir default here: geo files are not packaged in the APK and there
// is no exe dir to fall back to, so an Android caller must pass geoAssetsDir
// (or set xray.location.asset itself) for geo rules and for every mihomo start,
// whose home it is.
func platformInit(_ string) {
	C.relax_fdsan()
}

func SetAndroidSessionGuard(confirm func(string) bool, finish func(string), over func(int64)) {
	confirmSessionGuard = confirm
	finishSessionGuard = finish
	platformSessionOver = over
}
