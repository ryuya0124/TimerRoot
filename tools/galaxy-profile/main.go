// galaxy-profile inspects an ARM64 boot Image, its BTF, and a matching
// kallsyms snapshot. It never runs or builds the exploit.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/cilium/ebpf/btf"
)

type symbol struct {
	name string
	addr uint64
}

func symbols(path string) (map[string]uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := make(map[string]uint64)
	s := bufio.NewScanner(f)
	for s.Scan() {
		p := strings.Fields(s.Text())
		if len(p) != 3 {
			continue
		}
		v, e := strconv.ParseUint(p[0], 16, 64)
		if e == nil && v != 0 {
			out[p[2]] = v
		}
	}
	return out, s.Err()
}

func member(spec *btf.Spec, name, member string) (size, offset uint64, err error) {
	types, err := spec.AnyTypesByName(name)
	if err != nil {
		return 0, 0, err
	}
	seen := map[[2]uint64]bool{}
	for _, candidate := range types {
		t, ok := candidate.(*btf.Struct)
		if !ok {
			continue
		}
		for _, m := range t.Members {
			if m.Name != member {
				continue
			}
			if m.Offset%8 != 0 {
				return 0, 0, fmt.Errorf("%s.%s is not byte aligned", name, member)
			}
			seen[[2]uint64{uint64(t.Size), uint64(m.Offset / 8)}] = true
		}
	}
	if len(seen) != 1 {
		return 0, 0, fmt.Errorf("%s.%s has %d distinct BTF layouts", name, member, len(seen))
	}
	for key := range seen {
		return key[0], key[1], nil
	}
	panic("unreachable")
}

func calls(image []byte, text, start uint64, bytes int, target uint64) ([]uint64, error) {
	if start < text || start-text+uint64(bytes) > uint64(len(image)) {
		return nil, fmt.Errorf("function outside Image")
	}
	var found []uint64
	base := start - text
	for off := uint64(0); off+4 <= uint64(bytes); off += 4 {
		ins := binary.LittleEndian.Uint32(image[base+off:])
		if ins&0xfc000000 != 0x94000000 {
			continue
		} // BL imm26
		delta := int64(int32(ins<<6)>>6) << 2
		pc := start + off
		if uint64(int64(pc)+delta) == target {
			found = append(found, pc)
		}
	}
	return found, nil
}

func mustSymbol(s map[string]uint64, name string) uint64 {
	v := s[name]
	if v == 0 {
		fmt.Fprintf(os.Stderr, "required symbol %s missing\n", name)
		os.Exit(2)
	}
	return v
}

func main() {
	imagePath := flag.String("image", "", "uncompressed ARM64 boot Image")
	btfPath := flag.String("btf", "", "matching vmlinux BTF")
	symPath := flag.String("kallsyms", "", "matching nonzero kallsyms snapshot")
	release := flag.String("release", "", "exact uname -r")
	nokaslr := flag.Bool("nokaslr", false, "confirmed nokaslr in this boot's /proc/cmdline")
	flag.Parse()
	if *imagePath == "" || *btfPath == "" || *symPath == "" || *release == "" {
		flag.Usage()
		os.Exit(2)
	}
	image, err := os.ReadFile(*imagePath)
	if err != nil {
		panic(err)
	}
	if len(image) < 0x40 || string(image[0x38:0x3c]) != "ARMd" {
		panic("not an ARM64 boot Image")
	}
	btfImage, err := os.ReadFile(*btfPath)
	if err != nil {
		panic(err)
	}
	s, err := symbols(*symPath)
	if err != nil {
		panic(err)
	}
	bf, err := os.Open(*btfPath)
	if err != nil {
		panic(err)
	}
	defer bf.Close()
	spec, err := btf.LoadSpecFromReader(bf)
	if err != nil {
		panic(err)
	}
	text := mustSymbol(s, "_text")
	begin := mustSymbol(s, "begin_new_exec")
	execNS := mustSymbol(s, "exec_task_namespaces")
	cleanup := mustSymbol(s, "posix_cpu_timers_exit")
	allocTimer := mustSymbol(s, "alloc_posix_timer")
	kmalloc := mustSymbol(s, "kmem_cache_alloc_noprof")
	copyProcess := mustSymbol(s, "copy_process")
	kmallocNode := mustSymbol(s, "kmem_cache_alloc_node_noprof")
	// The boot Image starts at _text, including its PE header. A mismatched
	// kallsyms snapshot will fail the call-site checks below.
	execCalls, err := calls(image, text, begin, 0x1100, execNS)
	if err != nil {
		panic(err)
	}
	cleanupCalls, err := calls(image, text, begin, 0x1100, cleanup)
	if err != nil {
		panic(err)
	}
	timerCalls, err := calls(image, text, allocTimer, 0x100, kmalloc)
	if err != nil {
		panic(err)
	}
	taskCalls, err := calls(image, text, copyProcess, 0x1200, kmallocNode)
	if err != nil {
		panic(err)
	}
	fmt.Printf("release: %s\n_text: %#x\nnokaslr confirmed: %t\n", *release, text, *nokaslr)
	fmt.Printf("Image SHA-256: %x\nBTF SHA-256: %x\n", sha256.Sum256(image), sha256.Sum256(btfImage))
	for _, field := range [][2]string{{"task_struct", "cred"}, {"task_struct", "real_cred"}, {"cred", "uid"}, {"cred", "security"}, {"selinux_state", "enforcing"}, {"selinux_state", "initialized"}, {"k_itimer", "it"}} {
		size, off, e := member(spec, field[0], field[1])
		if e != nil {
			fmt.Printf("BTF %s.%s: %v\n", field[0], field[1], e)
		} else {
			fmt.Printf("BTF %s.%s: size=%#x offset=%#x\n", field[0], field[1], size, off)
		}
	}
	fmt.Printf("exec_task_namespaces calls: %v\nposix_cpu_timers_exit calls: %v\n", hexList(execCalls), hexList(cleanupCalls))
	if len(execCalls) == 1 && len(cleanupCalls) == 1 {
		if cleanupCalls[0] > execCalls[0] {
			fmt.Println("CVE-2026-98260 fix order: ABSENT (cleanup remains after exec_task_namespaces)")
		} else {
			fmt.Println("CVE-2026-98260 fix order: PRESENT (or different control flow; inspect manually)")
		}
	} else {
		fmt.Println("CVE-2026-98260 fix order: UNKNOWN (ambiguous call sites)")
	}
	fmt.Printf("alloc_posix_timer kmem_cache_alloc calls: %v\n", hexList(timerCalls))
	for _, call := range timerCalls {
		fmt.Printf("candidate trace return site: %#x, low21=%#x\n", call+4, (call+4)&0x1fffff)
	}
	fmt.Printf("copy_process kmem_cache_alloc_node calls: %v\n", hexList(taskCalls))
	for _, call := range taskCalls {
		fmt.Printf("candidate task trace return site: %#x, low21=%#x\n", call+4, (call+4)&0x1fffff)
	}
	fmt.Println("This is a static profile candidate, not an exploit-success test.")
	if !*nokaslr {
		fmt.Println("Do not use runtime kallsyms as static profile addresses without resolving KASLR.")
	}
}

func hexList(in []uint64) []string {
	out := make([]string, len(in))
	for i, x := range in {
		out[i] = fmt.Sprintf("%#x", x)
	}
	sort.Strings(out)
	return out
}
