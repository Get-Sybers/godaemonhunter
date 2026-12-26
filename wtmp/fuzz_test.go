package wtmp

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"maps"
	"math"
	"net"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Get-Sybers/gopinfo/record"
	"github.com/Get-Sybers/gopinfo/tstamp"

	"github.com/Get-Sybers/godaemonhunter/internal/parsertest"
)

// slot writes a login record into the slot of its file, the way the host does.
// ok is false for a record no host writes: text that was not UTF-8 came out
// replaced, and a time or a session has to have room.
func slot(rec utmpRecord) (b []byte, ok bool) {
	for _, s := range []string{rec.Username, rec.Hostname, rec.Terminal, rec.TerminalID} {
		if strings.ContainsRune(s, '\uFFFD') {
			return nil, false
		}
	}
	at := time.Unix(0, 0)
	if rec.EventTime != "" {
		var err error
		if at, err = time.Parse(tstamp.ISO8601Layout, rec.EventTime); err != nil {
			return nil, false
		}
	}
	sec, usec := at.Unix(), int32(at.Nanosecond()/1000)
	if sec < 0 || sec > math.MaxInt32 || int64(int32(rec.Session)) != rec.Session {
		return nil, false
	}
	if rec.Source != "utmpx" {
		b = mkUtmp(rec.LoginType, rec.PID, rec.Terminal, rec.TerminalID, rec.Username, rec.Hostname,
			net.ParseIP(rec.IPAddress), int32(sec), usec)
		if rec.IPAddress == "0.0.0.0" { // four zeros are no address: it was ::ffff:0.0.0.0
			copy(b[348:364], net.IPv4zero)
		}
		binary.LittleEndian.PutUint16(b[332:], uint16(rec.ExitTerm))
		binary.LittleEndian.PutUint16(b[334:], uint16(rec.ExitStatus))
		binary.LittleEndian.PutUint32(b[336:], uint32(rec.Session))
		return b, true
	}
	b = make([]byte, utmpxRecLen)
	copy(b[0:256], rec.Username)
	copy(b[256:260], rec.TerminalID)
	copy(b[260:292], rec.Terminal)
	binary.LittleEndian.PutUint32(b[292:], uint32(rec.PID))
	binary.LittleEndian.PutUint16(b[296:], uint16(rec.LoginType))
	binary.LittleEndian.PutUint32(b[300:], uint32(sec))
	binary.LittleEndian.PutUint32(b[304:], uint32(usec))
	copy(b[308:564], rec.Hostname)
	return b, true
}

// logins parses a utmp or utmpx file.
func logins(t *testing.T, data []byte, family string) ([]utmpRecord, error) {
	t.Helper()
	return parsertest.Records[utmpRecord](t, 8*len(data), func(w *record.Writer) (int, error) {
		return parseStream(bytes.NewReader(data), family, nil, w, nowarn)
	})
}

// lastLogins parses a lastlog file.
func lastLogins(t *testing.T, data []byte) ([]lastlogRecord, error) {
	t.Helper()
	return parsertest.Records[lastlogRecord](t, 8*len(data), func(w *record.Writer) (int, error) {
		return parseStream(bytes.NewReader(data), lastlogBase, nil, w, nowarn)
	})
}

// FuzzParseUtmp: whatever the bytes, a file gives one record for each slot of
// a type that means something, all in one layout, or is refused, and a record
// written back into a slot reads the same.
func FuzzParseUtmp(f *testing.F) {
	login := mkUtmp(7, 4242, "pts/0", "ts/0", "alice", "198.51.100.7", net.ParseIP("198.51.100.7"), 1767225600, 481000)
	logout := mkUtmp(8, 4242, "pts/0", "ts/0", "", "", nil, 1767229200, 0)
	remote := mkUtmp(6, 900, "ttyS0", "", "LOGIN", "2001:db8::1", net.ParseIP("2001:db8::1"), -1, 2_000_000_000)
	file := bytes.Join([][]byte{login, make([]byte, utmpRecLen), logout, remote}, nil)
	f.Add(false, file)
	f.Add(false, onARM("wtmp", file))
	f.Add(false, append(bytes.Clone(login), 7, 0, 1))
	f.Add(false, onARM("wtmp", file)[:3*utmpRecLen])
	f.Add(false, bytes.Repeat([]byte{0xAB}, 10*utmpRecLen))
	var mac []byte
	for _, rec := range []utmpRecord{
		{Username: "utmpx-1.00", LoginType: utmpxSigType},
		{PID: 1, LoginType: 2},
		{Username: "gl", TerminalID: "s000", Terminal: "ttys000", PID: 512, LoginType: 7, Hostname: "10.0.0.5"},
	} {
		rec.Source, rec.EventTime = "utmpx", "2024-04-02T12:08:07.976757Z"
		b, _ := slot(rec)
		mac = append(mac, b...)
	}
	f.Add(true, mac)

	f.Fuzz(func(t *testing.T, onMac bool, data []byte) {
		family, names := "wtmp", utTypeNames
		if onMac {
			family, names = "utmpx", utmpxTypeNames
		}
		recs, err := logins(t, data, family)
		if err != nil {
			return
		}
		// used lists the slots of a type that means something, by what stands in them
		used := func(size, typeAt, pidAt, userAt, userLen int) (out []string) {
			for s := data; len(s) >= size; s = s[size:] {
				if typ := int16(binary.LittleEndian.Uint16(s[typeAt:])); names[typ] != "" && typ != utEmpty && typ != utmpxSigType {
					out = append(out, fmt.Sprint(typ, int32(binary.LittleEndian.Uint32(s[pidAt:])), parsertest.Text(cstr(s[userAt:][:userLen]))))
				}
			}
			return out
		}
		var got []string
		for _, rec := range recs {
			got = append(got, fmt.Sprint(rec.LoginType, rec.PID, rec.Username))
		}
		if onMac && !slices.Equal(got, used(utmpxRecLen, 296, 292, 0, 256)) ||
			!onMac && !slices.Equal(got, used(384, 0, 4, 44, 32)) && !slices.Equal(got, used(400, 0, 4, 44, 32)) {
			t.Fatalf("records %q are not the slots of either layout", got)
		}
		for _, rec := range recs {
			if rec.LoginTypeName != names[rec.LoginType] {
				t.Fatalf("type %d is called %q", rec.LoginType, rec.LoginTypeName)
			}
			back, ok := slot(rec)
			if !ok {
				continue
			}
			files := [][]byte{back}
			if !onMac {
				files = append(files, onARM(family, back))
			}
			for _, back := range files {
				if again, err := logins(t, back, family); err != nil || len(again) != 1 || !reflect.DeepEqual(again[0], rec) {
					t.Fatalf("%+v written back into %d bytes reads as %+v, %v", rec, len(back), again, err)
				}
			}
		}
	})
}

// FuzzParseLastlog: whatever the bytes, a table gives one record for each slot
// with something in it, under the uid the slot stands for in one of the
// layouts, or is refused.
func FuzzParseLastlog(f *testing.F) {
	table := mkLastlog(map[uint32][3]string{0: {"1767225600", "tty1", ""}, 3: {"1767229200", "pts/0", "ws.example"}})
	f.Add(table)
	f.Add(onARM(lastlogBase, table))
	f.Add(mkLastlog(map[uint32][3]string{1: {"", "", "left behind"}})[:2*lastlogLen-1])
	f.Fuzz(func(t *testing.T, data []byte) {
		recs, err := lastLogins(t, data)
		if err != nil {
			return
		}
		used := func(word int) (uids []uint32) {
			size := word + 32 + 256
			for uid, b := uint32(0), data; len(b) >= size; uid, b = uid+1, b[size:] {
				if !bytes.Equal(b[:word], make([]byte, word)) || b[word] != 0 || b[word+32] != 0 {
					uids = append(uids, uid)
				}
			}
			return uids
		}
		var got []uint32
		for _, rec := range recs {
			got = append(got, rec.UID)
		}
		if !slices.Equal(got, used(4)) && !slices.Equal(got, used(8)) {
			t.Fatalf("records for uids %v, slots used by %v on x86 and %v on ARM", got, used(4), used(8))
		}
	})
}

// FuzzBothLayouts: logins come back as they were, each of them, whether x86 or
// 64-bit ARM wrote them, however many there are and whatever is in them.
func FuzzBothLayouts(f *testing.F) {
	f.Add(uint8(24), uint8(6), "pts/0", "ts/0", "alice", "198.51.100.7", uint32(1767225600), uint32(481000), int32(7), []byte{198, 51, 100, 7})
	f.Add(uint8(25), uint8(5), "ssh:notty", "", "\x01\xff", "2001:db8::1", uint32(1<<31-65), uint32(0), int32(-1), []byte(net.ParseIP("2001:db8::1")))
	f.Add(uint8(1), uint8(1), "~", "~~", "reboot", "6.12.0", uint32(17), uint32(0), int32(0), []byte{})
	f.Fuzz(func(t *testing.T, n, typ uint8, line, id, user, host string, at, usec uint32, session int32, ip []byte) {
		n %= 64
		at %= math.MaxInt32 - 64
		field := func(s string, size int) string { // what a host has room for, up to a zero
			s, _, _ = strings.Cut(s, "\x00")
			return s[:min(len(s), size)]
		}
		line, id, user, host = field(line, 32), field(id, 4), field(user, 32), field(host, 256)

		var file []byte
		for i := range n {
			b := mkUtmp(int16(1+typ%9), int32(i), line, id, user, host, nil, int32(at)+int32(i), int32(usec%1e6))
			binary.LittleEndian.PutUint32(b[336:], uint32(session))
			copy(b[348:364], ip)
			file = append(file, b...)
		}
		x86, err := logins(t, file, "wtmp")
		if err != nil || len(x86) != int(n) {
			t.Fatalf("%d records of %d logins, %v", len(x86), n, err)
		}
		for i, rec := range x86 {
			if rec.PID != int32(i) || rec.LoginType != int16(1+typ%9) || rec.Session != int64(session) ||
				rec.Terminal != parsertest.Text(line) || rec.TerminalID != parsertest.Text(id) ||
				rec.Username != parsertest.Text(user) || rec.Hostname != parsertest.Text(host) ||
				rec.EventTime != tstamp.Unix(int64(at)+int64(i), int64(usec%1e6)*1000) {
				t.Fatalf("login %d came out as %+v", i, rec)
			}
		}
		if arm, err := logins(t, onARM("wtmp", file), "wtmp"); err != nil || !reflect.DeepEqual(arm, x86) {
			t.Fatalf("written on ARM %+v, %v; on x86 %+v", arm, err, x86)
		}

		line = "pts/" + strings.Map(func(r rune) rune { return ' ' + r%('~'-' ') }, field(line, 28))
		slots := map[uint32][3]string{}
		for i := range uint32(n) { // 0 alone, neighbours, and some apart
			slots[i*i*uint32(typ)%500] = [3]string{strconv.Itoa(int(at)), line, host}
		}
		var table []byte
		if n > 0 {
			table = mkLastlog(slots)
		}
		last, err := lastLogins(t, table)
		var got []uint32
		for _, rec := range last {
			if got = append(got, rec.UID); rec.Terminal != line || rec.Hostname != parsertest.Text(host) || rec.EventTime != tstamp.Unix(int64(at), 0) {
				t.Fatalf("the last login of %d came out as %+v", rec.UID, rec)
			}
		}
		if uids := slices.Sorted(maps.Keys(slots)); err != nil || !slices.Equal(got, uids) {
			t.Fatalf("last logins of %d, want %d, %v", got, uids, err)
		}
		if arm, err := lastLogins(t, onARM(lastlogBase, table)); err != nil || !reflect.DeepEqual(arm, last) {
			t.Fatalf("written on ARM %+v, %v; on x86 %+v", arm, err, last)
		}
	})
}
