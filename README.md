# こもれび公開投稿クライアント

Go と TypeScript から、こもれびの公開投稿を取得・検索したり、単一端末の鍵で署名して投稿・返信したりできます。

## 公開投稿を読んでみる

[こもれびの公開リレー](https://komorebi.ast.moe) に直接接続します。リレーの起動やアカウントの作成、秘密鍵の用意は不要です。以下の例は読み取り専用で、取得できた投稿の表示名と本文、検証時に除外した件数を表示します。

### Go 1.27.5 以降

空のディレクトリで次のコマンドを実行し、下のコードを `main.go` に保存して `go run .` で実行します。

```sh
go mod init example.org/komorebi-reader
go get github.com/ieee0824/komorebi-client@latest
```

```go
package main

import (
    "context"
    "fmt"
    "log"

    client "github.com/ieee0824/komorebi-client"
)

func main() {
    c, err := client.New("https://komorebi.ast.moe")
    if err != nil { log.Fatal(err) }
    page, err := c.List(context.Background(), client.Query{Author: "@ast"})
    if err != nil { log.Fatal(err) }
    for _, post := range page.Posts {
        fmt.Printf("%q  %q\n", post.Name, post.Body)
    }
    fmt.Println("除外した件数", page.Skipped)
}
```

### TypeScript

npm レジストリには未公開です。Node.js 22 以降で、利用するプロジェクトのルートから次のコマンドを実行してください。リポジトリを取得済みなら、最初のコマンドを省略してディレクトリ名を合わせてください。

```sh
git clone https://github.com/ieee0824/komorebi-client.git
(cd komorebi-client/typescript && npm ci && npm pack)
npm install ./komorebi-client/typescript/komorebi-client-0.1.0.tgz
```

以下は TypeScript の ESM で利用できます。そのまま `read.mjs` に保存して `node read.mjs` でも実行できます。

```ts
import { Client } from "@komorebi/client";

const c = new Client("https://komorebi.ast.moe");
const page = await c.list({ author: "@ast" });
for (const post of page.posts) {
  console.log(JSON.stringify([post.name, post.body]));
}
console.log("除外した件数", page.skipped);
```

## 投稿・返信する

**上の接続先で送信すると、本文と表示名がこもれびに公開されます。** 動作確認だけなら末尾のテストを使ってください。

以下はアプリで保管している単一端末の鍵を使う例です。`version` には本人が確認した公開設定の版を指定します。新規アカウントの初期値は 0 です。返信するときだけ、送信先の投稿 ID を指定してください。

### Go

`key` は `*mldsa.PrivateKey`、`version` は `int64` です。新しい鍵は `crypto/mldsa` の `mldsa.GenerateKey(mldsa.MLDSA65())` で生成できます。

```go
post, err := c.Publish(context.Background(), key, client.Draft{
    Name: "表示名", Body: "公開する本文", VisibilityVersion: version,
    // ReplyTo: original.ID,
})
if err != nil { log.Fatal(err) }
fmt.Println(post.ID)
```

### TypeScript

`seed` は32バイトの `Uint8Array` です。新しいシードは `@komorebi/client` の `generateSeed()` で生成できます。

```ts
const post = await c.publish(seed, {
  name: "表示名", body: "公開する本文", visibilityVersion: version,
  // replyTo: original.id,
});
console.log(post.id);
```

## アカウントを指定して読む

最新の公開投稿を読むには、TypeScript では `await c.list({author: "@ast"})`、Go では `c.List(ctx, client.Query{Author: "@ast"})` を使います。複数ページを読む場合は、最初に名前を照合して取得した ID を使い回せます。

### TypeScript

```ts
import { Client } from "@komorebi/client";

const c = new Client("https://komorebi.ast.moe");
const author = await c.resolveHandle("@ast");
let before = "";
do {
  const page = await c.list({ author, before });
  for (const post of page.posts) console.log(JSON.stringify([post.name, post.body]));
  before = page.next;
} while (before);
```

### Go

```go
ctx := context.Background()
c, err := client.New("https://komorebi.ast.moe")
if err != nil { log.Fatal(err) }
id, err := c.ResolveHandle(ctx, "@ast")
if err != nil { log.Fatal(err) }
q := client.Query{Author: id}
for {
    page, err := c.List(ctx, q)
    if err != nil { log.Fatal(err) }
    for _, post := range page.Posts {
        fmt.Printf("%q  %q\n", post.Name, post.Body)
    }
    if page.Next == "" { break }
    q.Before = page.Next
}
```

### 署名と承認の確認

- `ResolveHandle` / `resolveHandle` は名前の登録先とルート鍵の署名を確認し、完全一致したアカウントの ID を返します。初回の名前と ID の対応は確認先を信頼します。同じクライアントでは、その後の別 ID への変更を拒否します。
- 一覧取得と個別取得の両方で、追加端末や Bot による投稿の署名と承認履歴を1件ずつ照合します。端末や Bot の権限が失効した後も、過去の投稿は投稿 ID と署名者の組み合わせが当時の承認記録に残っている場合に読めます。以前の承認を使った新しい投稿は除外します。
- 追加端末や Bot の承認履歴と最新の公開設定は、ミラーから読む場合も確認先に問い合わせます。承認履歴の照合はアカウントごとに最大1分です。Go ではコンテキストで期限を指定できます。

## 使い方と制約

- 読み取りに秘密鍵は不要です。`List/list` は最大20件です。`next` があれば次回の `before` に、差分同期では `head` を次回の `since` に渡します。両者は併用できません。`since` を指定しても `delta` が false なら先頭から再取得してください。
- `author` はアカウントのルート公開鍵の SHA-256、`replyTo` は投稿 ID です。`search` はリレーが本文の部分一致で返す候補です。`Get/get` は投稿 ID で1件取得します。返すのは署名された原文で、編集の反映や削除の追跡は行いません。検索に使われた最新本文と異なることがあります。
- こもれびの公開イベント仕様に従い、投稿 ID と ML-DSA-65 署名を検証します。複数端末への移行後、ルート鍵で署名した投稿は初期の承認記録に含まれる ID だけを返します。単一端末からパスキーへ移行したアカウントは、従来の形式（v1）と公開履歴が1,024件を超える場合の分割形式（v2）の両方に対応しています。v2 では、必要な履歴ページだけを確認先から取得し、署名済みのハッシュと投稿 ID を照合します。Go と TypeScript は、承認された追加端末や Bot の公開投稿も読み込めます。投稿自体の検証失敗や未承認の投稿は一覧の `Skipped/skipped` に数え、個別取得ではエラーにします。権限の照合に失敗すると一覧もエラーになり、同期位置を進めません。
- 投稿・返信・Bot 投稿では、表示名は80文字、本文は自動リンクになる HTTP・HTTPS の URL を除いて180文字までです。URL は最大5件、1件あたり UTF-8 で2,048バイトまでです。URL の前後の空白やリンク外の句読点は文字数に含みます。旧仕様で投稿された、URL を含めて180文字以内の投稿は、URL が6件以上あっても読み取れます。
- `Publish/publish` で返信するときは `ReplyTo/replyTo` を指定します。公開設定の版は新規アカウントで 0 です。既存アカウントでは本人が公開を確認した版を使います。投稿前に移行状態と公開設定を照合し、変更済みの設定は本人の署名を検証します。鍵設定中、版の不一致、移行処理中、移行後、照合失敗時には本文を送信しません。確認直後に設定が変わると、リレーは保存を拒否しても本文を受け取る場合があります。自動再送は行いません。通信失敗時には保存済みの可能性があり、再実行すると別の投稿 ID になります。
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

## パスキーで承認するBot（Go）

Bot対応のリレーとブラウザ版が必要です。Goモジュールのルートで次を実行します。

```sh
mkdir -p "$HOME/.komorebi"
key="$HOME/.komorebi/info.key"
go run ./cmd/komorebi-bot -key "$key" -qr init
```

1. URLを開くか、ログイン済みのスマホでQRを読み取ります。再表示には `init` の代わりに `link` を使います。ローカル開発時は各コマンドに `-origin http://localhost:8080` を指定してください。
2. 「設定」→「パスキー」→「Bot連携」で、自分が生成した指紋と全桁一致することを確認し、「Botを許可」を押してパスキーで承認します。指紋の手入力も可能です。
3. 同じ画面から「Bot設定用のアカウント識別子」をコピーし、以下の例の `ACCOUNT` に設定します。実行すると公開投稿されます。

```sh
ACCOUNT='ここに64桁の識別子'
printf '%s\n' 'お知らせです' | go run ./cmd/komorebi-bot -key "$key" -account "$ACCOUNT" -name 'こもれび運営' post
```

返信時は `post` の前に `-reply 投稿ID` を指定します。ライブラリからは `client.BotID(key.PublicKey())` と `c.PublishBot(ctx, key, account, client.Draft{Name: name, Body: text})` を使えます。信頼する投稿先で公開状態とBot承認を毎回確認し、取得した公開設定の版を使用します。確認直後の権限変更時は保存を拒否されても本文が投稿先に届く場合があります。

- 秘密鍵は所有者のみ読み書きできるファイルに平文で保存します。リポジトリ外に保管してください。QRとURLには公開鍵の指紋だけを含みます。
- 1アカウント4つまで。公開テキストと返信専用です。鍵設定中は投稿できません。DM、プロフィール変更、画像投稿、設定変更は許可されません。
- 同じ設定画面で失効できます。復旧コードによる鍵の再発行でも全Botが失効します。再登録には新しい鍵が必要です。
- Go の `List` / `Get` と TypeScript の `list` / `get` で、承認済みの Bot が署名した公開テキスト投稿と返信を読み込めます。閲覧に Bot の秘密鍵は不要です。Bot が署名した画像付き投稿とリポストは対象外です。
- 複数リレーの構成では、パスキーの管理記録を確定する先頭のリレーを投稿先に指定します。直近の承認状態変更以降の公開イベントが合計1,000件に達するとBot投稿は停止します。権限変更時の競合でも最長30秒間停止します。送信結果が不明な場合は投稿一覧を確認し、重複送信に注意してください。
- パスキーの紛失時には「関連端末とBotも失効」または「関連Botも失効」を選びます。通常の「解除」では承認済みBotの権限が残ります。
