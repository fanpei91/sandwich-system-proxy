package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func testIPRanges(values ...string) []*ipRange {
	db := make([]*ipRange, 0, len(values))
	for _, v := range values {
		db = append(db, &ipRange{value: v})
	}
	return db
}

func TestIPDBCacheRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".sandwich", "chinaipdb.txt")
	fetchedAt := time.Now().UTC().Truncate(time.Second)
	require.NoError(t, saveIPDBCacheFile(path, testIPRanges("1.0.1.0/24", "2001:da8::/32"), fetchedAt))

	loaded, gotFetchedAt, err := loadIPDBCacheFile(path)
	require.NoError(t, err)
	require.Equal(t, fetchedAt, gotFetchedAt)
	require.Len(t, loaded, 2)

	proxy := &localProxyServer{chinaIPRangeDB: &iPRangeDB{}}
	proxy.setIPRangeDB(loaded)
	require.True(t, proxy.chinaIPRangeDB.contains(net.ParseIP("1.0.1.1")))
	require.True(t, proxy.chinaIPRangeDB.contains(net.ParseIP("2001:da8::1")))
	require.False(t, proxy.chinaIPRangeDB.contains(net.ParseIP("8.8.8.8")))

	// 目录里不残留临时文件
	entries, err := os.ReadDir(filepath.Dir(path))
	require.NoError(t, err)
	require.Len(t, entries, 1)
}

func TestLoadIPDBCacheReplacesEmbeddedDB(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".sandwich", "chinaipdb.txt")
	require.NoError(t, saveIPDBCacheFile(path, testIPRanges("1.0.1.0/24"), time.Now()))

	proxy := &localProxyServer{chinaIPRangeDB: &iPRangeDB{}}
	proxy.setIPRangeDB(testIPRanges("106.85.37.0/24"))
	require.True(t, proxy.chinaIPRangeDB.contains(net.ParseIP("106.85.37.170")))

	gotFetchedAt, err := proxy.loadIPDBCache()
	require.NoError(t, err)
	require.False(t, gotFetchedAt.IsZero())
	require.True(t, proxy.chinaIPRangeDB.contains(net.ParseIP("1.0.1.1")))
	require.False(t, proxy.chinaIPRangeDB.contains(net.ParseIP("106.85.37.170")))
}

func TestLoadIPDBCacheFailureKeepsEmbeddedDB(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".sandwich", "chinaipdb.txt")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte("# fetched_at=2026-01-01T00:00:00Z\nnot-a-cidr\n"), 0o600))

	proxy := &localProxyServer{chinaIPRangeDB: &iPRangeDB{}}
	proxy.setIPRangeDB(testIPRanges("106.85.37.0/24"))
	_, err := proxy.loadIPDBCache()
	require.Error(t, err)
	require.True(t, proxy.chinaIPRangeDB.contains(net.ParseIP("106.85.37.170")))
}

func TestCacheNeedsRefresh(t *testing.T) {
	ttl := 24 * time.Hour
	require.True(t, cacheNeedsRefresh(time.Time{}, ttl))
	require.True(t, cacheNeedsRefresh(time.Now().Add(-25*time.Hour), ttl))
	require.False(t, cacheNeedsRefresh(time.Now().Add(-time.Hour), ttl))
}

func TestNextIPDBRetryDelay(t *testing.T) {
	require.Equal(t, 10*time.Minute, nextIPDBRetryDelay(0))
	require.Equal(t, 20*time.Minute, nextIPDBRetryDelay(10*time.Minute))
	require.Equal(t, time.Hour, nextIPDBRetryDelay(40*time.Minute))
	require.Equal(t, time.Hour, nextIPDBRetryDelay(time.Hour))
}

func TestSaveIPDBCacheRefusesEmptyDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chinaipdb.txt")
	require.Error(t, saveIPDBCacheFile(path, nil, time.Now()))
	_, err := os.Stat(path)
	require.True(t, os.IsNotExist(err))
}
