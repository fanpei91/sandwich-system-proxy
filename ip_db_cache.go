package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const ipDBCacheFetchedAtPrefix = "# fetched_at="

func ipDBCachePath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".sandwich", "chinaipdb.txt"), nil
}

// loadIPDBCacheFile 解析缓存文件。任何非注释行不是合法 CIDR 都视为缓存损坏。
func loadIPDBCacheFile(path string) ([]*ipRange, time.Time, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer f.Close()

	var (
		db        []*ipRange
		fetchedAt time.Time
	)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			if v, ok := strings.CutPrefix(line, ipDBCacheFetchedAtPrefix); ok {
				fetchedAt, _ = time.Parse(time.RFC3339, v)
			}
			continue
		}
		if _, _, err := net.ParseCIDR(line); err != nil {
			return nil, time.Time{}, fmt.Errorf("invalid CIDR %q in IP database cache: %w", line, err)
		}
		db = append(db, &ipRange{value: line})
	}
	if err := scanner.Err(); err != nil {
		return nil, time.Time{}, err
	}
	if len(db) == 0 {
		return nil, time.Time{}, fmt.Errorf("empty IP database cache: %s", path)
	}
	return db, fetchedAt, nil
}

// cacheNeedsRefresh 判断缓存是否缺失或已超过 ttl。
func cacheNeedsRefresh(fetchedAt time.Time, ttl time.Duration) bool {
	if fetchedAt.IsZero() {
		return true
	}
	return time.Since(fetchedAt) >= ttl
}

// saveIPDBCacheFile 先写同目录临时文件再 rename，避免留下半截缓存。
func saveIPDBCacheFile(path string, db []*ipRange, fetchedAt time.Time) error {
	if len(db) == 0 {
		return fmt.Errorf("refuse to save empty IP database cache")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".chinaipdb-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if tmpName != "" {
			os.Remove(tmpName)
		}
	}()

	w := bufio.NewWriter(tmp)
	fmt.Fprintf(w, "# sandwich china ip database cache\n# fetched_at=%s\n", fetchedAt.UTC().Format(time.RFC3339))
	for _, r := range db {
		w.WriteString(r.value)
		w.WriteByte('\n')
	}
	if err := w.Flush(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	tmpName = ""
	return nil
}
