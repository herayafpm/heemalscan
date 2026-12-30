//go:build linux && (amd64 || arm64)

package agentclient

import (
	"context"
	"net/http"

	"github.com/herayafpm/heemalscan/internal/agentlink"
)

const (
	gitBlobLookupBatch = 8
	gitBlobStoreBatch  = 25
)

func (s *Scanner) lookupGitBlobCache(ctx context.Context, state State, client *http.Client, keys []string) map[string]agentlink.GitBlobCacheEntry {
	result := map[string]agentlink.GitBlobCacheEntry{}
	if client == nil || state.Server == "" || len(keys) == 0 {
		return result
	}
	for start := 0; start < len(keys) && ctx.Err() == nil; start += gitBlobLookupBatch {
		end := min(len(keys), start+gitBlobLookupBatch)
		var response agentlink.GitBlobCacheResponse
		status, err := exchangeLimit(ctx, state.Server, http.MethodPost, "/agent/v1/git/blobs/lookup",
			client, agentlink.GitBlobCacheLookup{Keys: keys[start:end]}, &response, 2*1024*1024)
		if err != nil || status != http.StatusOK {
			continue
		}
		for _, item := range response.Items {
			if item.Key == "" || len(item.SHA256) != 64 {
				continue
			}
			result[item.Key] = item
		}
	}
	return result
}

func (s *Scanner) storeGitBlobCache(ctx context.Context, state State, client *http.Client, items []agentlink.GitBlobCacheEntry) {
	if client == nil || state.Server == "" || len(items) == 0 || ctx.Err() != nil {
		return
	}
	for start := 0; start < len(items) && ctx.Err() == nil; start += gitBlobStoreBatch {
		end := min(len(items), start+gitBlobStoreBatch)
		_, _ = exchangeLimit(ctx, state.Server, http.MethodPost, "/agent/v1/git/blobs/store",
			client, agentlink.GitBlobCacheStore{Items: items[start:end]}, nil, 4096)
	}
}
