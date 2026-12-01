//go:build cgo

package threatintel

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"go.uber.org/zap"

	"trail/internal/database"
)

func newServiceTestDB(t *testing.T) *database.DB {
	t.Helper()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "svc.db"), zap.NewNop())
	if err != nil {
		t.Fatalf("建库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// 配置是启停的唯一权威。关闭方向好理解，容易漏的是**恢复方向**：
// 名单里删掉某个源之后，它必须重新变成启用，否则这个源就再也起不来了
// （页面上没有手动开关，库里也改不回去）。
func TestEnsureSourcesDisableAndRestore(t *testing.T) {
	db := newServiceTestDB(t)

	// 第一轮：把 virustotal 放进停用名单。
	svc := NewService(db, Config{DisabledSources: []string{"virustotal"}}, zap.NewNop())
	if err := svc.EnsureSources(context.Background()); err != nil {
		t.Fatalf("注册源失败: %v", err)
	}
	src, err := db.GetThreatIntelSource("virustotal")
	if err != nil || src == nil {
		t.Fatalf("读取源失败: %v", err)
	}
	if src.Enabled {
		t.Fatal("disabled_sources 里的源应被停用")
	}

	// 第二轮：名单里删掉它，重新构造服务（模拟改完配置重启）。
	svc2 := NewService(db, Config{}, zap.NewNop())
	if err := svc2.EnsureSources(context.Background()); err != nil {
		t.Fatalf("再次注册源失败: %v", err)
	}
	src2, err := db.GetThreatIntelSource("virustotal")
	if err != nil || src2 == nil {
		t.Fatalf("再次读取源失败: %v", err)
	}
	if !src2.Enabled {
		t.Fatal("从停用名单移除后，源应恢复启用")
	}
}

// 停用名单匹配要大小写不敏感，否则写错大小写会静默失效。
func TestEnsureSourcesDisabledMatchingIsCaseInsensitive(t *testing.T) {
	db := newServiceTestDB(t)
	svc := NewService(db, Config{DisabledSources: []string{"VirusTotal"}}, zap.NewNop())
	if err := svc.EnsureSources(context.Background()); err != nil {
		t.Fatalf("注册源失败: %v", err)
	}
	src, _ := db.GetThreatIntelSource("virustotal")
	if src == nil || src.Enabled {
		t.Fatal("大小写不同也应命中停用名单")
	}
}

// CacheTTL 要有可观察效果：配置里给了就按配置写进源的 ttl_seconds，
// 否则这个配置项等于没用。
func TestEnsureSourcesAppliesCacheTTL(t *testing.T) {
	db := newServiceTestDB(t)
	svc := NewService(db, Config{CacheTTL: 15 * time.Minute}, zap.NewNop())
	if err := svc.EnsureSources(context.Background()); err != nil {
		t.Fatalf("注册源失败: %v", err)
	}
	src, _ := db.GetThreatIntelSource("internetdb")
	if src == nil {
		t.Fatal("应注册 internetdb")
	}
	if src.TTLSeconds != 900 {
		t.Errorf("ttl_seconds 应为 900，实际 %d", src.TTLSeconds)
	}
}

// 已有同步在跑时，第二个入口必须立刻拿到 ErrSyncInProgress，而不是排队。
func TestSyncFeedRejectsWhenAnotherSyncRunning(t *testing.T) {
	db := newServiceTestDB(t)
	svc := NewService(db, Config{}, zap.NewNop())

	feedSyncMu.Lock()
	_, err := svc.SyncFeed(context.Background(), "feodo")
	feedSyncMu.Unlock()

	if !errors.Is(err, ErrSyncInProgress) {
		t.Fatalf("应返回 ErrSyncInProgress，实际 %v", err)
	}

	// 全量入口同样要通过 started=false 表达"没启动"，而不是伪装成失败。
	feedSyncMu.Lock()
	results, errs, started := svc.SyncAllFeeds(context.Background())
	feedSyncMu.Unlock()
	if started {
		t.Error("已有同步在跑时 started 应为 false")
	}
	if len(results) != 0 || len(errs) != 0 {
		t.Errorf("未启动时不应产生结果或错误：results=%v errs=%v", results, errs)
	}
}

// Maintain 是启动时调用的一次性清理。这里验证它真的清掉过期内容、
// 又不误伤仍然有效的数据——清理写错比不清理更糟。
func TestMaintainClearsOnlyExpired(t *testing.T) {
	db := newServiceTestDB(t)
	svc := NewService(db, Config{FeedTTL: 30 * 24 * time.Hour}, zap.NewNop())
	if err := svc.EnsureSources(context.Background()); err != nil {
		t.Fatalf("注册源失败: %v", err)
	}

	now := time.Now().UTC()
	past := now.Add(-time.Hour).Format("2006-01-02 15:04:05")
	future := now.Add(time.Hour).Format("2006-01-02 15:04:05")

	// 两条缓存：一条已过期，一条还有效。
	if err := db.PutThreatIntelCache(database.ThreatIntelCacheEntry{
		Source: "internetdb", IndicatorType: "ip", Normalized: "203.0.113.1",
		Category: database.ThreatCategoryExposure, Verdict: database.ThreatVerdictExposure,
		ExpiresAt: past,
	}); err != nil {
		t.Fatalf("写过期缓存失败: %v", err)
	}
	if err := db.PutThreatIntelCache(database.ThreatIntelCacheEntry{
		Source: "internetdb", IndicatorType: "ip", Normalized: "203.0.113.2",
		Category: database.ThreatCategoryExposure, Verdict: database.ThreatVerdictExposure,
		ExpiresAt: future,
	}); err != nil {
		t.Fatalf("写有效缓存失败: %v", err)
	}

	// 两条订阅条目：一条很久以前抓的（超过 30 天保留期），一条是新的。
	oldFetch := now.Add(-31 * 24 * time.Hour).Format("2006-01-02 15:04:05")
	if _, err := db.UpsertThreatIntelFeed([]database.ThreatIntelFeedEntry{
		{Source: "feodo", IndicatorType: "ip", Normalized: "203.0.113.10", Category: "c2", FetchedAt: oldFetch},
		{Source: "feodo", IndicatorType: "ip", Normalized: "203.0.113.11", Category: "c2"},
	}); err != nil {
		t.Fatalf("写订阅条目失败: %v", err)
	}

	cacheDeleted, feedDeleted, err := svc.Maintain(context.Background())
	if err != nil {
		t.Fatalf("清理失败: %v", err)
	}
	if cacheDeleted != 1 {
		t.Errorf("应清掉 1 条过期缓存，实际 %d", cacheDeleted)
	}
	if feedDeleted != 1 {
		t.Errorf("应清掉 1 条超期订阅，实际 %d", feedDeleted)
	}

	// 有效的那些必须还在。
	if kept, _ := db.GetThreatIntelCache("internetdb", "ip", "203.0.113.2"); kept == nil {
		t.Error("未过期的缓存被误删了")
	}
	// feed 侧必须断言「留下的是哪一条」，不能只看数量：
	// 如果清理条件写反（删新的留下旧的），总数仍然是 1，只看 total 抓不住。
	remaining, total, err := db.ListThreatIntelFeed(database.ThreatIntelFeedFilter{Source: "feodo"}, 10, 0)
	if err != nil {
		t.Fatalf("查询订阅条目失败: %v", err)
	}
	if total != 1 || len(remaining) != 1 {
		t.Fatalf("未超期的订阅条目应只保留 1 条，实际 %d", total)
	}
	if remaining[0].Normalized != "203.0.113.11" {
		t.Errorf("留下的应是新抓的那条 203.0.113.11，实际 %q", remaining[0].Normalized)
	}
	if gone, _ := db.GetThreatIntelFeedByIndicator("ip", "203.0.113.10"); len(gone) != 0 {
		t.Errorf("超期条目 203.0.113.10 应被删除，实际仍在")
	}
}

// expires_at 为 NULL 的缓存行表示「永不过期」，清理时必须保留。
// PurgeExpiredThreatIntelCache 用 IS NOT NULL 过滤，这条钉住该语义。
func TestMaintainKeepsCacheWithoutExpiry(t *testing.T) {
	db := newServiceTestDB(t)
	svc := NewService(db, Config{FeedTTL: 30 * 24 * time.Hour}, zap.NewNop())
	if err := svc.EnsureSources(context.Background()); err != nil {
		t.Fatalf("注册源失败: %v", err)
	}
	if err := db.PutThreatIntelCache(database.ThreatIntelCacheEntry{
		Source: "internetdb", IndicatorType: "ip", Normalized: "203.0.113.3",
		Category: database.ThreatCategoryExposure, Verdict: database.ThreatVerdictExposure,
		// 不设置 ExpiresAt，落库后是 NULL。
	}); err != nil {
		t.Fatalf("写无过期缓存失败: %v", err)
	}
	if _, _, err := svc.Maintain(context.Background()); err != nil {
		t.Fatalf("清理失败: %v", err)
	}
	if kept, _ := db.GetThreatIntelCache("internetdb", "ip", "203.0.113.3"); kept == nil {
		t.Error("没有过期时间的缓存行不应被清掉")
	}
}

// 没有过期数据时 Maintain 应安静返回 0，不能报错——它挂在启动路径上，
// 报错会变成每次启动一条警告噪音。
func TestMaintainOnCleanDatabase(t *testing.T) {
	db := newServiceTestDB(t)
	svc := NewService(db, Config{FeedTTL: 30 * 24 * time.Hour}, zap.NewNop())
	if err := svc.EnsureSources(context.Background()); err != nil {
		t.Fatalf("注册源失败: %v", err)
	}
	cacheDeleted, feedDeleted, err := svc.Maintain(context.Background())
	if err != nil {
		t.Fatalf("空库清理不应报错: %v", err)
	}
	if cacheDeleted != 0 || feedDeleted != 0 {
		t.Errorf("空库不应删除任何东西，实际 cache=%d feed=%d", cacheDeleted, feedDeleted)
	}
}
