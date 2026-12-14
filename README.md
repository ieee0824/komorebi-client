# こもれび公開投稿クライアント

信頼するリレーに接続して公開投稿の原文を取得し、単一端末の鍵でテキスト投稿と返信を送信します。公開専用です。下記の例は 別途起動したローカルリレー（`http://127.0.0.1:8081`） にテスト用の新規アカウントとして投稿します。実運用では HTTPS を使い、リレーの URL は信頼する設定から渡してください。

## Go 1.27.5

Go モジュールのルートで以下を実行します。

```sh
go get github.com/ieee0824/komorebi-client@latest
```

```go
package main

import (
    "context"
    "crypto/mldsa"
    "fmt"
    "log"

    client "github.com/ieee0824/komorebi-client"
)

func main() {
    ctx := context.Background()
    c, err := client.New("http://127.0.0.1:8081")
    if err != nil { log.Fatal(err) }
    key, err := mldsa.GenerateKey(mldsa.MLDSA65())
    if err != nil { log.Fatal(err) }
    post, err := c.Publish(ctx, key, client.Draft{Name: "Go", Body: "こんにちは"})
    if err != nil { log.Fatal(err) }
    page, err := c.List(ctx, client.Query{Author: post.Author})
    if err != nil { log.Fatal(err) }
    fmt.Println(post.ID, len(page.Posts), page.Skipped)
}
```

## TypeScript

Node.js 22 以降の ESM、または Web Crypto と Fetch が使えるブラウザ向けのバンドラーを想定しています。ブラウザからの接続はリレーの CORS 設定に従います。npm レジストリには未公開です。

```sh
# リポジトリのルートで実行
(cd typescript && npm ci && npm pack --pack-destination /tmp)
# 利用するアプリで実行
npm install /tmp/komorebi-client-0.1.0.tgz
```

```ts
import { Client, generateSeed } from "@komorebi/client";

const c = new Client("http://127.0.0.1:8081");
const seed = generateSeed();
const post = await c.publish(seed, {
  name: "TypeScript", body: "こんにちは", visibilityVersion: 0,
});
const original = await c.get(post.id);
await c.publish(seed, {
  name: "TypeScript", body: "返信", replyTo: original.id, visibilityVersion: 0,
});
const page = await c.list({ replyTo: original.id });
console.log(page.posts, page.skipped);
```

## 使い方と制約

- 読み取りに秘密鍵は不要です。`List/list` は最大20件です。`next` があれば次回の `before` に、差分同期では `head` を次回の `since` に渡します。両者は併用できません。`since` を指定しても `delta` が false なら先頭から再取得してください。
- `author` は署名公開鍵の SHA-256、`replyTo` は投稿 ID です。`search` はリレーが本文の部分一致で返す候補です。`Get/get` は投稿 ID で1件取得します。返すのは署名された原文で、編集の反映や削除の追跡は行いません。検索に使われた最新本文と異なることがあります。
- こもれびの公開イベント仕様 に従い、投稿 ID、ML-DSA-65 署名、作者と署名鍵の一致を検証します。複数端末への移行後、ルート鍵で署名した投稿は初期の承認記録に含まれる ID だけを返します。ルート署名と全承認者の署名を確認します。追加端末の署名は引き続き対象外です。投稿自体の検証失敗や未承認の投稿は一覧の `Skipped/skipped` に数え、個別取得ではエラーにします。権限の照合に失敗すると一覧もエラーになり、同期位置を進めません。
- `Publish/publish` は表示名80文字、本文180文字までです。返信は `ReplyTo/replyTo` を指定します。公開設定の版は新規アカウントで 0 です。既存アカウントでは本人が公開を確認した版を使います。投稿前に移行状態と公開設定を照合し、変更済みの設定は本人の署名を検証します。鍵設定中、版の不一致、移行処理中、移行後、照合失敗時には本文を送信しません。確認直後に設定が変わると、リレーは保存を拒否しても本文を受け取る場合があります。自動再送は行いません。通信失敗時には保存済みの可能性があり、再実行すると別の投稿 ID になります。
- 毎回鍵を生成すると作者が変わります。同じ作者で使う場合は32バイトの秘密シードを安全に保管してください。Go では `key.Bytes()` で取得し、`mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)` で復元できます。シードをログやリレーに送らないでください。ブラウザ版のアカウント作成、ID予約、パスキー、限定公開、DM、画像送信は含みません。

## 接続先と権限の確認

HTTP は localhost とループバック IP に限定し、それ以外は HTTPS が必要です。標準のコンストラクタは接続先を権限の確認先としても信頼します。読み取り専用ミラーから取得する場合は、次のように信頼する確認先を別に指定してください。投稿本文を送信するのは確認先だけです。

```go
c, err := client.NewWithAuthority("https://relay2.komorebi.ast.moe", "https://komorebi.ast.moe")
```

```ts
const c = new Client("https://relay2.komorebi.ast.moe", "https://komorebi.ast.moe");
```

確認先には照会した作者 ID が伝わります。確認先が停止している間は検証できない投稿を返しません。初期の承認記録と確認済み設定の版はクライアントのメモリに保持し、以前の状態への巻き戻りを拒否します。同じインスタンスを再利用してください。初回や再起動後に確認先自体が移行や設定変更を隠した場合、単独の照会では検出できません。

## テスト

リポジトリのルートで実行します。外部リレーや既存のアカウントは不要です。

```sh
go test -race ./...
(cd typescript && npm ci && npm test)
```
