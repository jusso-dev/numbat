package vuln

import (
	"regexp"
	"strings"
)

// notKernels are the packages whose names start like a kernel's.
var notKernels = map[string]bool{"linux-firmware": true, "linux-base": true, "linux-atm": true, "linux-sound-base": true}

// rpmKernelSource matches what the Red Hat family, SUSE, Amazon and Azure Linux build kernels from. Firmware and live patches
// also start with "kernel", and are ordinary packages.
var rpmKernelSource = regexp.MustCompile(`^kernel(\d+\.\d+|-(rt|uek|default|default-base|azure|hwe|mshv|64k|64kb|docs|source|source-\w+|syms|syms-\w+|obs-\w+))?$`)

// rpmKernelImage matches the packages that hold a kernel to run.
var rpmKernelImage = regexp.MustCompile(`^kernel(\d+\.\d+|-(rt|uek|uek64k|default|azure|hwe|mshv|64k|64kb))?(-64k)?(-base)?(-core)?$`)

// kernelPackage reports whether a package was built from a kernel. Each kernel makes dozens of them, and Ubuntu has a
// kernel for each cloud, such as linux-aws.
func kernelPackage(name, source string) bool {
	if rpmKernelSource.MatchString(source) {
		return true
	}
	return !notKernels[source] && (source == "linux" || strings.HasPrefix(source, "linux-") || strings.HasPrefix(name, "linux-image-"))
}

// kernelImage reports whether a kernel package is one that can run. The others are headers and tools.
func kernelImage(name string, deb bool) bool {
	if deb {
		image := debKernel(name)
		return image != "" && isDigit(image[0]) // linux-image-generic only points at the newest one
	}
	return rpmKernelImage.MatchString(name)
}

func debKernel(name string) string {
	image, _ := strings.CutPrefix(strings.Replace(name, "linux-image-unsigned-", "linux-image-", 1), "linux-image-")
	return image
}

// kernelRuns reports whether a kernel package is the one that is running. running is what "uname -r" says.
func kernelRuns(name, version, running, family string) bool {
	switch family {
	case "ubuntu", "debian":
		return strings.HasPrefix(running, debKernel(name))
	case "sles", "leap":
		// SUSE counts rebuilds in the package and not in the kernel, which has its flavour at the end instead:
		// kernel-default 6.4.0-150700.53.11.1 runs as 6.4.0-150700.53.11-default.
		i := strings.LastIndexByte(running, '-')
		if i < 0 {
			return false
		}
		flavour := "kernel" + running[i:]
		return (name == flavour || name == flavour+"-base") && strings.HasPrefix(version+".", running[:i]+".")
	}
	_, version = splitEpoch(version)
	return strings.HasPrefix(running, version)
}

// kernelLine is the part of a kernel's version that stays the same while it gets fixes. Oracle has several lines of its
// own kernel for each release, under one name, and a fix in one says nothing about the others.
func kernelLine(version string) string {
	_, version = splitEpoch(version)
	parts := strings.SplitN(version, ".", 3)
	if len(parts) < 3 {
		return version
	}
	return parts[0] + "." + parts[1]
}
