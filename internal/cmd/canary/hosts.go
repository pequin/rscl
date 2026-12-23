// Copyright 2026 Vasiliy Vdovin
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"fmt"
	"time"
)

// endpoint is one public GET request the runner repeats.
type endpoint struct {
	name    string        // short name in the reports
	path    string        // the request path
	query   [][2]string   // the query, in wire order
	every   time.Duration // how often the pair (rscl, net/http) runs
	weight  int           // Binance request weight; 0 elsewhere
	static  bool          // compare the content, not only the structure
	drop    []string      // top-level keys removed before a static compare
	timeout time.Duration // 0: the client's RequestTimeout
}

// host is one REST origin of an exchange.
type host struct {
	name         string        // binance, fapi, coinbase, kraken
	url          string        // https://host
	gap          time.Duration // the least time between two pairs
	weightLimit  int           // Binance weight per minute per IP; 0 elsewhere
	weightHeader string        // the response header with the used weight
	probe        string        // the path of the idle probe's request
	probeWeight  int
	endpoints    []endpoint
}

// budget is the share of a Binance weight limit the canary may use (§10).
const budget = 10 // percent

// weightPerMinute is the Binance weight the runner spends per minute: both
// sides of every pair, plus the idle probe at its fastest pause.
func (h *host) weightPerMinute(minPause time.Duration) float64 {
	w := 0.0
	for _, e := range h.endpoints {
		w += 2 * float64(e.weight) * float64(time.Minute) / float64(e.every)
	}
	if minPause > 0 {
		w += float64(h.probeWeight) * float64(time.Minute) / float64(minPause)
	}
	return w
}

const (
	binanceSymbol = "BTCUSDT"
	coinbasePair  = "BTC-USD"
	krakenPair    = "XBTUSD"
)

func q(kv ...string) [][2]string {
	out := make([][2]string, 0, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		out = append(out, [2]string{kv[i], kv[i+1]})
	}
	return out
}

// hosts are the four origins of §10 of the testing plan. Weights follow the
// Binance API docs; the runner also watches the used-weight header and
// pauses above the budget, so a stale weight here cannot exceed it.
var hosts = []host{
	{
		name: "binance", url: "https://data-api.binance.vision", gap: 500 * time.Millisecond,
		weightLimit: 6000, weightHeader: "X-Mbx-Used-Weight-1m",
		probe: "/api/v3/time", probeWeight: 1,
		endpoints: []endpoint{
			{name: "time", path: "/api/v3/time", every: 10 * time.Second, weight: 1},
			{name: "depth", path: "/api/v3/depth", query: q("symbol", binanceSymbol, "limit", "100"), every: 5 * time.Second, weight: 5},
			{name: "trades", path: "/api/v3/trades", query: q("symbol", binanceSymbol, "limit", "100"), every: 30 * time.Second, weight: 25},
			{name: "aggTrades", path: "/api/v3/aggTrades", query: q("symbol", binanceSymbol, "limit", "100"), every: 15 * time.Second, weight: 4},
			{name: "klines", path: "/api/v3/klines", query: q("symbol", binanceSymbol, "interval", "1m", "limit", "100"), every: 10 * time.Second, weight: 2},
			{name: "ticker24hr", path: "/api/v3/ticker/24hr", query: q("symbol", binanceSymbol), every: 10 * time.Second, weight: 2},
			{name: "bookTicker", path: "/api/v3/ticker/bookTicker", query: q("symbol", binanceSymbol), every: 5 * time.Second, weight: 2},
			{name: "avgPrice", path: "/api/v3/avgPrice", query: q("symbol", binanceSymbol), every: 30 * time.Second, weight: 2},
			{name: "exchangeInfo", path: "/api/v3/exchangeInfo", query: q("symbol", binanceSymbol), every: 5 * time.Minute, weight: 20, static: true, drop: []string{"serverTime"}},
			// The full spot exchangeInfo decodes to ~18 MB: the large gzip body.
			{name: "exchangeInfoAll", path: "/api/v3/exchangeInfo", every: 30 * time.Minute, weight: 20, static: true, drop: []string{"serverTime"}, timeout: time.Minute},
		},
	},
	{
		name: "fapi", url: "https://fapi.binance.com", gap: 500 * time.Millisecond,
		weightLimit: 2400, weightHeader: "X-Mbx-Used-Weight-1m",
		probe: "/fapi/v1/time", probeWeight: 1,
		endpoints: []endpoint{
			{name: "time", path: "/fapi/v1/time", every: 10 * time.Second, weight: 1},
			{name: "depth", path: "/fapi/v1/depth", query: q("symbol", binanceSymbol, "limit", "100"), every: 15 * time.Second, weight: 5},
			{name: "premiumIndex", path: "/fapi/v1/premiumIndex", query: q("symbol", binanceSymbol), every: 10 * time.Second, weight: 1},
			{name: "ticker24hr", path: "/fapi/v1/ticker/24hr", query: q("symbol", binanceSymbol), every: 10 * time.Second, weight: 1},
			{name: "bookTicker", path: "/fapi/v1/ticker/bookTicker", query: q("symbol", binanceSymbol), every: 10 * time.Second, weight: 2},
			{name: "klines", path: "/fapi/v1/klines", query: q("symbol", binanceSymbol, "interval", "1m", "limit", "100"), every: 15 * time.Second, weight: 2},
			{name: "aggTrades", path: "/fapi/v1/aggTrades", query: q("symbol", binanceSymbol, "limit", "100"), every: time.Minute, weight: 20},
			{name: "openInterest", path: "/fapi/v1/openInterest", query: q("symbol", binanceSymbol), every: 15 * time.Second, weight: 1},
			{name: "exchangeInfo", path: "/fapi/v1/exchangeInfo", every: 10 * time.Minute, weight: 1, static: true, drop: []string{"serverTime"}, timeout: time.Minute},
		},
	},
	{
		name: "coinbase", url: "https://api.exchange.coinbase.com", gap: 300 * time.Millisecond,
		probe: "/time",
		endpoints: []endpoint{
			{name: "time", path: "/time", every: 10 * time.Second},
			{name: "ticker", path: "/products/" + coinbasePair + "/ticker", every: 5 * time.Second},
			{name: "book", path: "/products/" + coinbasePair + "/book", query: q("level", "2"), every: 30 * time.Second},
			{name: "trades", path: "/products/" + coinbasePair + "/trades", query: q("limit", "100"), every: 10 * time.Second},
			{name: "candles", path: "/products/" + coinbasePair + "/candles", query: q("granularity", "60"), every: 30 * time.Second},
			{name: "stats", path: "/products/" + coinbasePair + "/stats", every: 30 * time.Second},
			{name: "product", path: "/products/" + coinbasePair, every: 5 * time.Minute, static: true},
			{name: "currency", path: "/currencies/BTC", every: 10 * time.Minute, static: true},
		},
	},
	{
		name: "kraken", url: "https://api.kraken.com", gap: 2 * time.Second,
		probe: "/0/public/Time",
		endpoints: []endpoint{
			{name: "time", path: "/0/public/Time", every: 30 * time.Second},
			{name: "status", path: "/0/public/SystemStatus", every: time.Minute},
			{name: "ticker", path: "/0/public/Ticker", query: q("pair", krakenPair), every: 15 * time.Second},
			{name: "depth", path: "/0/public/Depth", query: q("pair", krakenPair, "count", "100"), every: 20 * time.Second},
			{name: "trades", path: "/0/public/Trades", query: q("pair", krakenPair, "count", "100"), every: 30 * time.Second},
			{name: "ohlc", path: "/0/public/OHLC", query: q("pair", krakenPair, "interval", "1"), every: time.Minute},
			{name: "spread", path: "/0/public/Spread", query: q("pair", krakenPair), every: 30 * time.Second},
			{name: "assetPairs", path: "/0/public/AssetPairs", query: q("pair", krakenPair), every: 5 * time.Minute, static: true},
			{name: "assets", path: "/0/public/Assets", query: q("asset", "XBT"), every: 10 * time.Minute, static: true},
		},
	},
}

// hostsByName returns the named hosts in the order given.
func hostsByName(names []string) ([]host, error) {
	var out []host
	for _, n := range names {
		found := false
		for _, h := range hosts {
			if h.name == n {
				out, found = append(out, h), true
			}
		}
		if !found {
			return nil, fmt.Errorf("unknown host %q (binance, fapi, coinbase, kraken)", n)
		}
	}
	return out, nil
}
