# ルータ箱としての組み立て

状態: 叩き台（2026-11-10）。理想の設計図であり、今のコードの説明ではない。

関連: [`../charter.md`](../charter.md)の「作るもの」のルータ箱としての組み立て、
[`ce-processes.md`](ce-processes.md)（CEの各プロセス）、[`tables.md`](tables.md)（FEの表）。

FEと、rusterのCE（confd、ribd、neighd）に、既製のソフト（FRR、Kea、Unbound）と自作の制御
（PPPoE、DHCPクライアント、RA）を足して、一つのルータ箱として動かす。そのための設定の分け方と、
既製のソフトのつなぎ方を決める。

## 用語

- 全体の設定: 運用者が書く、ルータ箱の設定。FEの表とは別の形。`ruster.toml`と`ruster.lock`の二つからなる。
- 橋渡し役: 既製のソフト一つとrusterをつなぐ、rusterのプロセス。

## 設定の三段

```
API、CLI ─ ruster.toml（省略してよい）、またはlockの形をそのまま
  ▼
confd: 全体の設定を預かる。解決してlockの形にし、版を残し、確定と戻しを行う
  │ 各プロセスへ担当の部分だけを配る（lockの形）
  ├─ confd自身        インターフェース、アドレス、NAT、firewall、トンネル → FEの表
  ├─ ribd             静的経路、経路の優先度
  ├─ neighd           静的な近隣、RA
  ├─ ruster-frr       BGP、IS-IS、OSPF → FRRの設定
  ├─ ruster-kea       DHCPのサーバ → Keaの設定
  ├─ ruster-unbound   DNS → Unboundの設定
  ├─ ruster-pppoed    PPPoEの認証情報
  └─ ruster-dhcpc     WAN側のDHCPクライアント
FEの表（CORECONF）: confd、ribd、neighdだけが書く。どれもFEと直接つなぐ
```

- 設定を預かって配るのはconfd。confdはFEの表の書き手でもあるが、ほかのプロセスとFEの間を中継はしない。
  ribdやneighdはconfdから設定を受け取り、FEへは自分で書く。

- 全体の設定には、FEの表に当たる値（PPPoEのセッション番号と相手のMAC、MAP-Eのプレフィックスなど、
  実行中に決まる値）を書かない。それらは担当のプロセスが得て、confdへ送り手として渡す。
- 全体の設定の型はYANGで決める。標準のモジュール（`ietf-interfaces`、`ietf-ip`、`ietf-routing`、
  `ietf-nat`、`ietf-dhcp`など）を土台に、足りない部分を`ruster-*`のモジュールで足す。
- 各プロセスは、confdから自分の担当のモジュールだけを受け取る。担当の外の部分は受け取らない。
  受け取り口はモジュールごとの`/run/ruster/confd/part/<モジュール>/part.sock`（ディレクトリごとに権限を
  絞れる。ce-processes.mdの「socketの権限」）。プロセスがつないで担当のモジュールの名前（`dns`など）を
  POSTで送ると、confdはそのモジュールの部分をlockの形のTOMLでPUTし、変わるたびにPUTし直す。
  プロセスは受け入れたか断ったかをPUTへの応答で返す（`crates/confd/src/part.rs`）。

### `ruster.toml`と`ruster.lock`

Cargoの`Cargo.toml`と`Cargo.lock`に倣う。どちらもTOMLで書く。ファイルは入れ方の一つで、設定の正本は
confdが持つ。APIからも同じ形で入れられる。

- `ruster.toml`は人が書く。既定値と、ほかの設定から導ける値は省いてよい。
- `ruster.lock`は、`ruster.toml`をconfdが解決したもの。全てのパラメータを明示し、省略は無い。
  YANGで言えば、全体の設定のインスタンスを既定値も含めて書いたもの（RFC 6243の`report-all`）。
- 各プロセスはlockの形の設定だけを受け取り、既定値を持たない。必須の値が無ければエラーにする。
- 解決は共有のライブラリで行う。confdが使い、CLIも手元で解決の結果を見るのに使う。
- lockに入れる値と入れない値の線引き:
  - 入れる: 既定値と、設定だけから決まる値（PPPoEのMTUは親のMTUから8を引く、など）。
  - 入れない: 実行中の値と、実行中の値に依存する導出（委任されたプレフィックス、PPPoEのセッション、
    デフォルト経路から決まるfirewallの外側など）。これらは担当のプロセスが実行中に計算する。
    lockには値をどの送り手から受け取るかだけを書く。
  - 入れない: 既製のソフト（FRR、Kea、Unbound）の設定そのもの。橋渡し役がlockから作る。
- 一度解決したlockの値は、rusterを更新しても変わらない。既定値の変更を取り込むのは、運用者が明示して
  解決し直したときだけ（`cargo update`に当たる）。
- `ruster.toml`があるときは、lockを手で直さない。機械が設定を作るときは、lockの形を直接入れてよい。
- lockの形には版番号（`ruster_config::VERSION`）を付ける。前のlockが読めなくなる変更（既定値の無い鍵を
  足す、鍵を消す、名前や型や意味を変える）では版番号を上げる。lockの形が変わると落ちる試験
  （`crates/config/tests/lock.rs`）があり、版番号を上げるか、前のlockが読めることを確かめて試験の値を
  直すかを選ばせる。古い版番号のlockを新しい形へ書き換えることは、まだしていない。
- 更新の後で最新の版が読めないとき、confdはその版の`ruster.toml`を解決し直す。それも読めなければ、
  読める一番新しい版で起動し、ログに警告を出す（`crates/confd/src/versions.rs`）。止まるより、古い設定で
  動き続ける方を選ぶ。

### 反映の流れ

```
API、CLI → confd: 全体の設定の候補
confd: 解決し、型を検証する
confd → 各プロセス: 候補の版（担当の部分）
各プロセス: 意味を検証し、差分を返す（FEの表、FRRの設定、消えるNATセッションなど）
confd → API、CLI: 差分
API、CLI → confd: 確定
confd → 各プロセス: 確定
各プロセス: 反映する
```

上は目指す形。今の作り（`crates/confd/src/apply.rs`）では、差分を見て確定する二つの操作は一つ
（`ruster apply`）にまとまっている。

| CLI | confdがすること |
|---|---|
| `ruster diff FILE` | 解決し、型を検証する。各プロセスに候補を確かめさせ、どこにも反映せずに、confdの差分と各プロセスの答えを返す |
| `ruster apply FILE` | 同じく各プロセスに候補を確かめさせ、一つでも断れば誰にも送らずに断る。全員が受け入れられるなら全員へ送り、全員が受け入れたら版として残す。送った後で一つでも断ったら全員へ一つ前の設定を送り直す |
| `ruster apply --confirm-within M FILE` | applyと同じ。M分以内に`ruster confirm`が来なければ、一つ前の版を新しい版として送り直す |
| `ruster versions`、`ruster rollback N` | 版の一覧。版Nの設定をapplyと同じ道（候補の確認を含む）で送り、新しい版にする（間の版は消さない） |

- 表を受け取るFE、neighd、ribdには、表のsocketの`POST c/check`で聞く（`control-protocol.md`の
  「候補の確認」）。confdは、候補から作った表と、相手が今持っている表との差を付ける。
  - FEは、その表から本番と同じ手順で表を作ってみて、作れなければ理由を返す（ポートが運べないMTU、
    ポートと同じ名前のVLAN、NATの外側にアドレスが無い、など）。作ったものは捨てる。
    NATを使っている間は、候補でNATの対応（mapping）が切れるかも答える。切れるプロトコルごとに、理由と
    数の上限（`ruster show`の`nat`の数。期限切れも入る）を一行で出す。`ruster apply`の答えにも同じ行が付く。
    `ports`の範囲の中のportを新しく転送にする候補は、そのportをNATが持っているかがworkerにしか
    分からないので、「持っていれば切れる」と出す。
  - neighdとribdは、今は何でも受け取ると答える。
  - 前に送ったものへの答えがまだ無い相手には聞かない（何を持っているか分からないため）。
- 部分を受け取るプロセスには、部分のsocketの`POST <モジュール>/check`で聞く（`crates/confd/src/part.rs`）。
  プロセスは反映せずに、変わることを文で返すか、断る理由を返す。
  - `ruster-unbound`、`ruster-kea`、`ruster-frr`: 書くファイルの行の差分（FRRはパスワードなどを隠す）。
  - `ruster-pppoed`、`ruster-dhcpc`、neighdのRA: 部分の設定の行の差分（PPPoEのパスワードは隠す）と、
    始まる、やり直す、止まるもの（セッション、クライアント、RA）。
- confd自身の差分（`crates/confd/src/diff.rs`）は、最新の版と候補のlockの形の行の差分、confdが書くFEの表と、
  ribdへ渡す経路の変わる行。
- つながっていないプロセスは聞かず、「つながっていない」と出す（候補にそのモジュールがあるときだけ）。
  3秒で答えないプロセスは待たず、diffでは「答えなかった」、applyではそう書いて送る。
- 確認では分からないこともある（既製のソフトが読み直すときに断る、聞いた後でsourceの値が変わる、
  ribdを通った経路をFEが断る）。そのため、送った後で断られたら全員を一つ前の設定に戻す仕組みは
  二段目の守りとして残す。
- 版はconfdが`--state-dir`のファイルに残す（lockの形と、`ruster.toml`で来たときはその文。最新の50個。
  `crates/confd/src/versions.rs`）。書き込みは一時ファイル、fsync、rename、ディレクトリのfsyncの順。
- 起動したプロセスは、confdから最新の版を受け取る。confdが起動し直したときは、残した最新の版を読んで
  配り直す。起動時に渡すファイルは、版がまだ無いときだけ読み、版1になる。
- 「M分以内に確認しなければ戻す」の時刻はconfdが持つので、CLIがいなくなっても戻る。時刻は版より先に
  ファイルに書くので、待っている間にconfdが起動し直しても残りの時間を待つ。時刻を過ぎてから起動したときは、
  いつもどおり最新の版を配ってから、すぐ戻し始める（時刻がM分より先なら時計が戻ったとみなし、同じくすぐ戻す）。
  戻すときは、応答しないプロセスを待たない（ほかの変更と同じく30秒で待つのをやめる）。
  待っている間は、ほかのapplyとrollbackを断る。

## 橋渡し役

既製のソフト一つにつき一つ。仕事は三つ。

1. confdから受け取った担当の部分を、相手のソフトの設定に変えて書き、相手に読み直させる。
2. 相手から得た値を、rusterのCEのプロセスへ送り手として渡す。
3. 相手が必要とする動的な値（WAN側で得たDNSサーバなど）を、ほかのCEのプロセスから受け取って設定に入れる。

- 担当の部分は`confd/part/<モジュール>/part.sock`から受け取り、受け入れたか断ったかを返す（「設定の三段」）。相手のソフトの
  設定に書けない、または相手が読み直せないときは断り、書く前のファイルに戻す。confdは前の版に戻す。
- 既製のソフトの起動と再起動はsystemdに任せる。橋渡し役は相手を起動しない。
- 既製のソフトは、ルータ宛て通信を終端するkernelのnetnsで動く。FEから見るとTUNの先のホストになる。
- 相手のソフトの設定のうち、全体の設定で表せない部分は、運用者が書いたファイルを取り込めるようにする
  （FRRのroute-mapなど）。取り込んだ部分は橋渡し役が解釈しない。

### FRR（`ruster-frr`）

- FRRのzebraに、外の転送部へ経路を渡すFPM（`dplane_fpm_nl`）を使わせる。`ruster-frr`がFPMの受け手になり、
  受けた経路をribdへ送り手`frr`として渡す。kernelの経路表は使わない。FPMはTCPだけなので、`ruster-frr`は
  kernelのnetnsの`127.0.0.1:2620`で待ち、zebraの`frr`ユーザーのsocketからの接続だけを受ける。
- BGPなどのTCPは、kernelで終端する（TUN経由）。
- VRFごとのBGPは、FRRの`router bgp AS vrf vrf-<名前>`にする。`vrf-<名前>`はconfdがkernelに作るVRFのデバイスで、
  bgpdはそこに結び付けて相手とつなぐ。zebraはそのVRFの経路をVRFのtable（名前から決まる番号、
  `ruster_config::vrf_table`）でFPMへ出し、`ruster-frr`はtableからVRFを引いてribdのそのVRFの経路にする。
  次の転送先のインターフェースは、そのVRFのインターフェースのプレフィックスから決める。ほかのtableの経路は
  受けない。prefix-listとroute-mapはVRFごとに別の名前（`ruster-vrf-<名前>-…`）にする。
- 設定は全体の設定の`[bgp]`（VRFごとのものは`[[bgp.vrf]]`）と、IS-ISとOSPFの`[isis]`、`[ospf]`、`[ospf6]`（[`overlay.md`](overlay.md)の6.）。`ruster-frr`は`confd/part/frr/part.sock`でモジュール`frr`を受け取り、
  FRRの`frr.conf`を全部書いて`frr-reload.py`で読ませる。運用者のファイル（`include`）は最後にそのまま足す。
  取り込みは全部受け、送り出しは`networks`だけにする（RFC 8212の明示的な方針。ある近隣の経路を別の近隣へ流さない）。
- BGPだけのインターフェースはzebraへ教えない。confdがkernelのnetnsのTUNにルータのアドレスを付けるので、zebraは
  そこから直結のプレフィックスを知り、直結の近隣の次の転送先を到達できるとみなす。FEのポートのリンクの
  状態はzebraに伝わらない（BGPのholdで切れる）。IS-ISかOSPFを動かすインターフェースは、インターフェースごとの
  TAP（`rp-<名前>`）としてzebraに見え、その経路は`ruster-frr`がTAPの名前をFEのインターフェースの名前に戻して
  ribdへ渡す（[`overlay.md`](overlay.md)の6.）。
- 次の転送先: zebraはTUNしか見ないので、FPMの経路はゲートウェイのアドレスとTUNの番号で来る。経路の
  ゲートウェイが全部default VRFのインターフェースのプレフィックス（confdが部分`frr`の`connected`に入れる）に
  入っていれば、`ruster-frr`は一番長いプレフィックスのインターフェースとゲートウェイでribdへ渡す。一つでも
  入っていなければ、ゲートウェイのアドレスだけで渡し、ribdが自分の経路で解決する
  （ce-processes.mdの「次の転送先の解決」）。link-localのゲートウェイは、どのリンクか分からないので渡さない。
- 直結していない近隣（eBGPのmultihopや、静的経路の先のiBGP）も設定できる。セッションの設定
  （`ebgp-multihop`、`update-source`）と、zebraにkernelのdefault経路（TUN向け）で次の転送先を到達できると
  みなさせる`ip nht resolve-via-default`は、運用者のファイル（`include`）に書く。zebraはribdの静的経路を
  知らないため。その代わり、FEへ入れられるかはribdだけが判断し、bgpdは解決できない次の転送先の経路を
  選ぶことがある（その経路はFEに入らない）。
- IPv6の近隣へ広告する次の転送先のlink-localは、FEのそのポートのもの（MACから作る）にする。bgpdは
  TUNのlink-localを渡すが、それにはFEのどのポートも答えない。受けた経路は、link-localではなくグローバルの
  次の転送先を使わせる（どのインターフェースか分かるため）。どちらもroute-mapで行う。
- zebraはFPMに加えてkernelのnetnsにも経路を入れるが、行き先はTUNかTAPで、FEはどちらから出てきたパケットも
  kernelのパケットとして転送するので、転送には効かない。

### bird-rs（`ruster-bird`）

FRRの代わりに経路デーモンのbird-rsを使うときの橋渡し役。どちらを使うかは全体の設定の`routing-daemon`
（`"frr"`が既定、または`"bird-rs"`）で選び、一つのルータでは片方だけを動かす。

- 設定はFRRと同じ`[bgp]`（default VRFだけ）、`[isis]`、`[ospf]`、`[ospf6]`。`include`は選んだデーモンの書き方の
  ファイルで、bird.confの最後にそのまま足す。EVPNは`[[bgp.neighbor]]`の`evpn = true`で、その近隣にl2vpn evpnの
  チャネルを足す（bird-rsだけ。FRRのFPMはEVPNを運ばないので、confdは`routing-daemon = "frr"`では断る）。
- EVPNのVNIは、ブリッジのメンバーのVXLANとSRv6 EVPNのインターフェースから作る（confdが部分`bird`の`evpn`に
  入れる）。VNIは一台にいくつでもよいが、ブリッジごとに一つ（bird-rsの`protocol ruster`のethチャネルは、ブリッジ
  ごとに`ruster bridge "<名前>" vid N`でVLAN IDを付けて一つの表に入れる。bird-rs 374d143以降）。VLAN IDは
  4094までのVNIならVNIそのもの、それより大きいVNIには空いている番号を小さい順に割り当てる。ほかのVNIを足し引き
  してもずれないようにするため。VNIごとの`protocol evpn`は、そのVLAN IDのEthernetの経路だけを取る。VNIを足し引き
  しても、bird-rs（76f8105以降）は`protocol ruster`を作り直さず、変わったブリッジのMACだけを出し直す。ribdへの
  経路はそのまま残る（netns `bird-evpn`で、r2がVNI 200を外したときに確かめる）。SRv6では一つだけ
  （`protocol ruster`の`ruster vni`が一つのため）。RDの`<router-id>:<VNI>`の番号は2オクテットなので、65535を
  超えるVNIは断る。
- BGPの次の転送先（IBGP、multihop、EVPNの遠くのVTEP）は、bird-rsの別の表（`ruster_tun4`、`ruster_tun6`）で
  引く。その表には、default VRFのTUNの直結の経路と、IS-IS、OSPF、includeの`protocol static`の経路（`protocol pipe`で
  写す）を置く。includeでは、`ruster_`で始まる名前のprotocolや表を使わない（ruster-birdのもの）。主の表に
  直結の経路を入れると、`networks`の広告や学んだ経路の代わりに選ばれてしまうため。BGPで学んだ経路の先にある
  次の転送先は、今は解決しない。VXLANの`underlay-vrf`がdefaultでないものはEVPNのVNIにせず、設定のVTEPだけを使う。bird-rsの`protocol evpn`を一つ置き、RDは`<router-id>:<VNI>`（RFC 7432の7.9のtype 1）、route targetは`<AS>:<VNI>`
  （RFC 8365の5.1.2.1の自動の形）、VXLANは`router address`にインターフェースのlocalを、SRv6はその
  unicast-sidとmulticast-sidを書く。`protocol ruster`のethチャネルで、そのブリッジの名前（`ruster bridge`）に
  つなぐ。
- 経路はbird-rsの`protocol ruster`が、ribdへ送り手`bird`として直接書く（FPMは使わない）。ribdは`bird:<優先度>`を
  付けて起動する。次の転送先がTAP（`rp-<名前>`）のものは、bird-rsがFEのインターフェースの名前に戻して渡す。
  EVPNの表`ruster-evpn`も同じ接続で書き、FEの状態の`learned-entry`は`fe/state.sock`をobserveして読む
  （[`overlay.md`](overlay.md)の7.）。
- 経路はkernelに入れない（bird-rsの`protocol kernel`は使わない）。ルータ自身の通信は、confdが入れるTUN向けの
  default経路でFEへ渡り、FEがribdの選んだ経路で転送する。kernelにTAP向けの経路があると、ルータ自身の
  パケットがribdの選択を飛び越えるため（bird-rsの`docs/RUSTER.md`）。
- 送り出しは`networks`だけにする（FRRと同じ、RFC 8212）。取り込みは全部受ける。`networks`はbird-rsの中で
  到達できない経路として持つので、同じプレフィックスを近隣から学んでも、ribdへは渡らない。
- 反映: `ruster-bird`は`confd/part/bird/part.sock`でモジュール`bird`を受け取り、bird.confを全部作る。まず
  `birdc configure check "<新しいファイル>"`で確かめ、`8002`ならファイルを替えずに断る。通れば置き換えて
  `birdc configure`で読ませる。`0003`、`0004`（止めるprotocolを待っている）、`0019`は受け入れる。読めない
  設定は反映されず、bird-rsは前の設定のまま動く。`protocol ruster`の行き先を変えなければ、ribdへの接続は
  そのまま残る。
- bird-rsはsystemdが起動する（`-f`、`Type=simple`、kernelのnetnsで）。設定が読めないと起動しないので、
  `ruster-bird`の初回の反映より前は、unitの`ExecStartPre`で最小のbird.confを置く。制御のsocketは`-g`で
  `ruster-bird`のグループに渡す（今のunitは両方rootで動かし、`-g`は付けていない）。bird-rsはribdとFEのsocketが
  無いあいだ自分で繋ぎ直すので、起動の順番は問わない。`ruster-bird`のunitは、制御のsocketができるまで待つ。
- BGPのTCPはkernelで終端する（TUN経由）。IPv6の近隣へ広告する次の転送先のlink-localは、近隣のいる
  インターフェースのもの（MACから作る）を`next hop link local`で渡す（bird-rsは近隣の見つかったデバイス、
  つまりTUNのlink-localを付けるが、FEはそれに答えない）。受けた経路はグローバルの次の転送先を使う
  （`next hop prefer global`）。
- systemdのunitは`contrib/systemd/ruster-bird.service`と`bird-rs.service`（bird.confは`/etc/bird-rs/`、制御の
  socketは`/run/bird-rs.ctl`）。
- 試験: netns `bird-bgp`は、BGPをbird-rsどうしで張り、経路がFEに入って届くこと、IPv6の近隣がFEのポートの
  link-localを受けること、読めない設定を断ること、取り下げた経路が消えることを確かめる。bird-rsと`birdc-rs`の
  ディレクトリを`BIRD_RS`で渡し、無ければ飛ばす（終了コード77、netns-allは`skip`と出す）。EVPN、IS-IS、
  OSPFも同じ形で足す。netns `bird-evpn`は、ruster 2台にそれぞれbird-rsを付けてIBGP EVPNでつなぎ、VTEPを書かない
  VXLANで、type-3のVTEPとtype-2のMACがribdに入って届くこと、片方のbird-rsを止めると消えることを確かめる。
  netns `bird-igp`は、IS-ISとOSPFv2をTAP（`rp-r-wan`）の上で相手のbird-rsと動かし、両方の経路がFEに入って
  LANのホストから届くこと、passiveのインターフェースの経路を相手が学ぶことを確かめる。OSPFv3はbird-rsの
  testenvでFRRを相手に確かめてあり、ここでは書き方の試験だけ。
- IS-ISとOSPFは、FRRと同じ`[isis]`、`[ospf]`、`[ospf6]`をbird-rsの`protocol isis`、`protocol ospf v2`、`v3`に
  変える。インターフェースはTAPの名前（`rp-<名前>`）、passiveはIS-ISの`passive`とOSPFの`stub`、OSPFの
  point-to-pointは`type ptp`。経路は`protocol ruster`がBGPと同じくribdへ渡す（kernelには入れない）。
  IS-ISのIPv6は、FRRと同じくIPv6のプレフィックスを持つインターフェースでだけ運ぶ（ほかは`ipv6 off`、bird-rs
  89bcc5c以降）。インターフェースの無いOSPFは書かない。router IDはBGP、OSPF、OSPFv3の順に取り、IS-ISだけならNETのsystem IDの後ろ4オクテットにする。

### Kea（`ruster-kea`）

- LANのポートはFEが持ち、kernelからは見えない。DHCPのフレームは、FEの受け渡しの表でLANのポートから
  `ruster-kea`へ渡す。表の行はconfdが書く。全体の設定の`[[dhcp]]`のインターフェースごとに、UDPの67番
  （ブロードキャストと、更新のときのルータのアドレス宛て）を`kea`へ渡す行`dhcp-<インターフェース名>`。
- `ruster-kea`はDHCPのリレー（DHCPv4はRFC 1542とRFC 3046、DHCPv6はRFC 8415のrelay-forw）として振る舞い、
  kernelのnetnsのKeaへUDPで渡す。Keaの返事はクライアントへのフレームに戻し、FEの受け渡しで送り出す。
- Keaはkernelのnetnsのloopback（`lo/127.0.0.1`、変えられる）で、`dhcp-socket-type: udp`で待ち受ける。
  `ruster-kea`はインターフェースのアドレスのUDP 67番からリレーし、Keaは`giaddr`の67番へ返す。Keaの
  `giaddr`と同じアドレスでは待ち受けない（返事が自分に届いてしまう）。server identifierはインターフェースの
  アドレスにし、更新の要求もFEが`ruster-kea`へ渡す。
- `ruster-kea`はサブネットを一つのファイルに書き、運用者の`kea-dhcp4.conf`が`Dhcp4`の中で`<?include?>`で
  取り込む。lease database、制御用のsocket、ログは運用者のファイルに書く。書いたら制御用のsocketで
  `config-reload`を送る。Keaが断ったら前のファイルに戻して断る。Keaが動いていなければ受け入れる
  （起動したときに読む）。
- DHCPv6は全体の設定の`[[dhcp6]]`。confdはUDPの547番を`kea`へ渡す行`dhcp6-<インターフェース名>`を書き、
  `dhcp`の部分に入れて渡す。`ruster-kea`はインターフェースのグローバルなアドレスのUDP 547番からKeaの
  dhcp6（`lo/::1`）へRelay-forwardを送り、KeaはRelay-replyをそのアドレスへ返す。クライアントへの返事は
  ルータのリンクローカルアドレスから、クライアントが最後に送ってきたフレームのMACへ送る。Keaのdhcp6の
  ファイルも同じく運用者の`kea-dhcp6.conf`が取り込む。クライアントがDHCPv6を使うには、`[[ra]]`で
  `managed`か`other`を立てる。

### Unbound（`ruster-unbound`）

- Unboundは、ルータのLAN側のアドレスで待ち受ける（TUN経由）。
- 問い合わせを許す範囲は、全体の設定のLANのプレフィックスから作る。
- 上流のDNSサーバは、全体の設定に書くか（`upstream`）、`ruster-dhcpc`や`ruster-pppoed`がWAN側で得た値を
  使う（`upstream-from`に送り手の名前を書く）。得た値は送り手としてconfdへ渡り、confdは`dns`の部分を
  `ruster-unbound`へ渡すとき、その送り手が今持つDNSサーバを別の欄（`upstream-found`）で添える。lockの
  ファイルには入れない。`ruster-unbound`は`upstream`の後にそれらへforwardする。値が変われば部分を渡し直す。
- `ruster-unbound`は、待ち受け、許す範囲、上流を一つのファイルに書き、運用者の`unbound.conf`がそれを
  `include-toplevel:`で取り込む。ほかの設定（`local-data`など）は運用者のファイルに書く。
- 書いたら`systemctl restart unbound`（変えられる）で読み直させる。`unbound-control reload`では、
  新しい待ち受けのアドレスが開かれないため。

## 自作の制御

| プロセス | 中身 | 得た値の渡し先 |
|---|---|---|
| `ruster-pppoed` | PPPoEのDiscovery（RFC 2516）、LCP（RFC 1661）、認証（PAP、CHAP: RFC 1994）、IPCP（RFC 1332）、IPv6CP（RFC 5072） | セッション、アドレス、DNSサーバはconfd（DNSサーバはconfdから`ruster-unbound`へ）、経路はribd |
| `ruster-dhcpc` | DHCPv4（RFC 2131）、DHCPv6（RFC 8415）とプレフィックスの委任 | アドレス、プレフィックス、DNSサーバはconfd（DNSサーバはconfdから`ruster-unbound`へ）、経路はribd |
| neighd（RA） | LANへのRA（RFC 4861の6節） | なし。広告するプレフィックスはconfdから受け取る |

- PPPoEとDHCPのフレームは、FEの受け渡しの表で担当のプロセスへ渡す（[`fe-ce-split.md`](fe-ce-split.md)の
  「L2の制御のフレーム」）。
- 委任されたプレフィックスからLANのアドレスとMAP-Eの値を計算するのはconfd。全体の設定に「LANのIPv6は
  送り手`dhcp6-wan`の委任から、サブネット番号1」と書く（`ipv6-from = { source = "dhcp6-wan", subnet = 1 }`）。
  confdはそのサブネットの/64を作り、ルータのアドレスはその::1にする（MACからのEUI-64にしないのは、
  機器を替えてもアドレスが変わらないようにするため）。
- RAはNDの一部なのでneighdに置く。設定は全体の設定の`[[ra]]`（インターフェースごと）で、neighdは
  `confd/part/ra/part.sock`でモジュール`ra`を受け取る。neighdがconfdから受けている表（インターフェースとアドレス）は
  FEの表と同じ形で、RAの設定はその形に無いため。広告するプレフィックスは、インターフェースのIPv6アドレスの
  /64からlockの形に入れる。DHCPv6-PDで委任されたプレフィックスは実行中の値なので、lockには送り手を
  `prefix-from`に書くだけにする。インターフェースに`ipv6-from`があれば、`[[ra]]`の`prefix-from`は
  その送り手になり、confdが委任から作った/64を、委任の寿命を付けてneighdへ渡す部分に足す。

## 今の設定ファイルからの移り方

今の`ruster apply`のTOMLは、FEの表をほぼそのまま書いた形。次の順で移す。

1. lockの形（YANGの型と、そのTOMLでの書き方）を決め、confdが読めるようにする。
   既定値はconfdの各所から外し、解決のライブラリへ集める。今のTOMLは、型が変わるまで`ruster.toml`として
   読み、解決してlockの形にする。
2. 実行中に決まる値を、全体の設定から外す。
   - PPPoEのセッション番号と相手のMAC、IPCPで得たアドレス → 送り手（種類`pppoe`）から。設定のPPPoEの
     インターフェースは親と送り手の名前だけを書く（`pppoe = { parent = "wan", source = "pppoe-wan" }`）。
     FEのセッションのインターフェースは、送り手がセッションを持つ間だけある。送り手は`ruster-pppoed`か、
     手で書く道具（`ruster source`）。
   - MAP-Eのプレフィックス → `ruster-dhcpc`の委任から（`[map-e]`の`prefix-from`。固定の`prefix`も書ける）。
3. confdが各プロセスへ担当の部分を配り、候補、差分、確定を揃える形にする。
4. `ruster.toml`と、それを解決してlockの形にする機能。
5. APIから設定を入れる口。

## 確かめ方

netnsの試験に、FRR、Kea、Unboundを実際に動かす構成を足す。今のnetnsの試験と同じくローカルで回し、CIには入れない。
FRR、Kea、UnboundはUbuntuのパッケージを使う。

- FRR: 隣のnetnsのFRRとBGPを張り、受けた経路でFEが転送する。VRFごとのBGPは、同じアドレスを使う二つのVRFで
  それぞれの相手の経路がそのVRFにだけ入ることを確かめる（`netns-bgp-vrf.sh`）。
- Kea: LANのホストがDHCPでアドレスを得て、WANへ出られる。DHCPv6も同じ。
- Unbound: LANのホストが名前を引ける。
- PPPoE: 隣のnetnsのPPPoEサーバ（`pppoe-server`）とセッションを張り、MAP-EやNATの外側として使う。
- DHCPクライアント: 隣のnetnsのKeaからアドレスとプレフィックスを得て、LANのRAとMAP-Eに使う。

## 作る順番

1. `ruster.lock`と反映の流れ（上の「移り方」の1から3）。`ruster.toml`の新しい書き方は、lockの形が落ち着いてから。
2. Unbound。橋渡し役の型を決める。
3. Kea（リレーを含む）と、neighdのRA。
4. `ruster-dhcpc`（MAP-Eのプレフィックスを全体の設定から外す）。
5. FRR。
6. `ruster-pppoed`。

## 未決事項

- APIの形（CORECONFのままか、外から使いやすい形を足すか）。
