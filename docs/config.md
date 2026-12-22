# 設定の手引き

`ruster.toml`の書き方を、よく使うものから説明します。用途に合う例が[`examples`](../examples)にあれば、それを写して直すのが早道です。
全部の項目と既定値は、[`crates/config/src/lib.rs`](../crates/config/src/lib.rs)の先頭にあります（英語）。

この文書のTOMLは、上から全部つなげると1つの設定になります（試験`crates/confd/tests/examples.rs`で確かめています）。

## 書いてから使うまで

```bash
ruster check router.toml                      # 読めるかを確かめる。動いているルータは要らない
ruster resolve router.toml                    # 省いた値が何になるかを見る
ruster diff router.toml                       # 今の設定から何が変わるかを見る
ruster apply --confirm-within 10 router.toml  # 使う。10分以内にconfirmが無ければ元に戻る
ruster confirm                                # そのまま使うと決める
```

- 知らない項目があると断ります。書き間違いが黙って無視されることはありません。
- `resolve`の出力（lockの形）には、PPPoEのパスワードもそのまま出ます。

## 書く順番

- `routing-daemon`、`firewall-filtering`、`firewall-outside`は、最初の`[...]`より前に書きます。
- `[[interface]]`は、VLANとPPPoEなら親を先に、ブリッジならメンバーを先に書きます。
- `[[firewall]]`は、上から順に見て、最初に当たったものを使います。
- ほかの順番は自由です。

```toml
routing-daemon = "frr"   # 省略するとfrr。EVPNを使うときは"bird-rs"
```

## インターフェース

デバイス（FEのポート）ごとに1つ書きます。`name`はLinuxのデバイス名、`mac`はそのデバイスのMACと同じにします。

```toml
[[interface]]
name = "lan"
mac = "02:00:00:00:00:01"
ipv4 = "192.168.0.1/24"
ipv6 = ["2001:db8:5::1/64"]

[[interface]]
name = "wan"
mac = "02:00:00:00:00:02"
ipv4 = "198.51.100.2/24"
ipv6 = ["2001:db8:1::2/64"]
```

`mtu`は68から9216までで、省略すると1500です。1500より大きくするとき（ジャンボフレーム）は、次のことに気を付けます。

- そのポートのLinuxのデバイスのMTU以下にします。デバイスのMTUは`ip link set`などで自分で決めます（rusterは変えません）。ポートが運べない`mtu`を書いた設定は、反映のときにFEが断ります。デバイスのMTUを変えたら、FEを起動し直します。
- 運べる大きさはbackendで違います。AF_PACKETは9216まで、AF_XDPはデバイスのMTUで3826までです（NICのドライバによってはもっと小さくなります）。
- VLANは親より4小さい値までです。PPPoEのセッションは親が大きくても1492まで、トンネルと`[map-e]`は1460までです。
- MTUの違うリンクの間では、小さい方へ入らないパケットを、IPv4は分割するか送り手にMTUを知らせ、IPv6は送り手に知らせます。ブリッジのメンバーの間では、入らないフレームは捨てます。
- ルータ自身の通信は、そのVRFで一番大きい`mtu`まで運べます。

TCPの接続が大きすぎるパケットを送らないように、接続を開くときに両端が伝え合う大きさ（MSS）を、ルータが途中で下げられます。インターフェースに`tcp-mss`を書くと、そこを通って開く接続に、行きと戻りの両方で効きます。

```toml
[[interface]]
name = "wan2"
mac = "02:00:00:00:00:07"
tcp-mss = 1414      # "auto"、"off"、または数
```

- `"auto"`は、そのインターフェースが運べる大きさに合わせます（MTUから、IPv4は40、IPv6は60を引いた値）。PPPoEのセッション、トンネル、`[map-e]`では、書かなくても`"auto"`です。ほかは書かなければ`"off"`です。
- 数を書くと、IPv4のMSSをその数まで、IPv6はそれより20小さい数まで下げます。536から、MTUより40小さい数までです。動かしてから決まるMTU（PPPoE）がもっと小さければ、`"auto"`の値まで下げます。
- `[map-e]`にも同じ鍵を書けます（`tcp-mss = "off"`で止められます）。
- 下げるだけで、上げることはありません。ルータ自身の接続にも効きます。
- ブリッジのメンバーには書けません（中継するだけのフレームには触りません）。ブリッジ自身のインターフェースには書けます。

### 種類

何の`[[interface]]`になるかは、次のどの項目を書くかで決まります。どれも無ければポートです。ポートのほかは`mac`を省けます。

| 書く項目 | 種類 | 使い方 |
|---|---|---|
| （無し） | ポート | `mac`が要る |
| `parent`と`vlan` | VLAN | アドレスを付けるか、ブリッジのメンバーにする |
| `pppoe` | PPPoEのセッション | アドレスはセッションから受ける。`[[source]]`と`[[pppoe]]`も要る |
| `tunnel` | DS-Lite（IPv4をIPv6に包む） | `[[route]]`で既定の経路を向ける |
| `bridge` | ブリッジ | アドレスを付けると、ブリッジの中と外を経路でつなぐ |
| `vxlan`、`etherip`、`srv6-l2`、`srv6-evpn` | L2を運ぶトンネル | ブリッジのメンバーにする |

VLANの例です。

```toml
[[interface]]
name = "lan.20"
parent = "lan"
vlan = 20
ipv4 = "203.0.113.1/24"
```

ブリッジの例です。ポート`p1`と`p2`を1つのL2にまとめます。

```toml
[[interface]]
name = "p1"
mac = "02:00:00:00:00:03"

[[interface]]
name = "p2"
mac = "02:00:00:00:00:04"

[[interface]]
name = "br0"
bridge = { members = ["p1", "p2"] }
ipv4 = "192.168.30.1/24"
```

### 動かしてから決まる値

DHCPやPPPoEで受ける値は、設定に直接は書けません。値を受ける口を`[[source]]`で作り、使う側はその名前を書きます。

| `kind` | 受ける値 | 値を送るもの | 使う側 |
|---|---|---|---|
| `dhcp-client` | IPv4アドレス、DNSサーバ | `[[dhcp-client]]` | `ipv4-from`、`[dns]`の`upstream-from` |
| `dhcpv6-client` | 委任されたプレフィックス、IPv6アドレス、DNSサーバ | `[[dhcp-client]]`の`ipv6-source` | `ipv6-from`、`[map-e]`の`prefix-from`、`[dns]`の`upstream-from` |
| `pppoe` | セッション、IPv4アドレス、DNSサーバ | `[[pppoe]]` | `pppoe`、`[dns]`の`upstream-from` |

[`home-dhcp.toml`](../examples/home-dhcp.toml)と[`home-pppoe.toml`](../examples/home-pppoe.toml)が、そのまま使える例です。

## 経路

インターフェースのプレフィックスへの経路は自動でできるので、書くのはその先だけです。

```toml
[[route]]
prefix = "0.0.0.0/0"
interface = "wan"
via = "198.51.100.1"

[[route]]
prefix = "::/0"
interface = "wan"
via = "2001:db8:1::1"

[[route]]                # 使わない範囲宛てを捨てる。"reject"なら、届かないと返事をする
prefix = "10.0.0.0/8"
action = "discard"
```

DHCPとPPPoE（`default-route = true`）は、既定の経路も受けます。そのときは`[[route]]`に書きません。

## VRF

インターフェースと経路に`vrf`を書くと、別の経路表に分かれます。省略すると`default`です。`[nat]`、`[[firewall]]`、`[isis]`、`[ospf]`は`default`だけで働きます。BGPは`[[bgp.vrf]]`でVRFごとに動かせます（FRRのとき）。

```toml
[[interface]]
name = "mgmt"
mac = "02:00:00:00:00:05"
ipv4 = "192.168.0.1/24"  # 別のVRFなので、lanと同じアドレスでもよい
vrf = "mgmt"
```

## NAT

`inside`から`outside`へ出るIPv4を、`outside`のアドレスに変えます。

```toml
[nat]
inside = "lan"
outside = "wan"
```

- `inside`は1つだけです。ほかのインターフェース（上の`lan.20`）から出るIPv4は変えません。
- DS-Liteでは事業者がNATをするので書きません。MAP-Eでは`[map-e]`がNATもするので、`[nat]`の代わりに`[map-e]`を書きます。

### ポートの転送

`outside`のアドレスのあるportを、LANのホストへいつも届けます。

```toml
[[nat.forward]]
protocol = "tcp"        # "tcp"か"udp"
port = 443              # outsideのアドレスのport
to = "192.168.1.10"     # 届け先のホスト
to-port = 8443          # 届け先のport。省略するとportと同じ
```

- 外のどの相手からでも届きます。`[[firewall]]`を書いているときは、届け先のアドレスとportで通す規則も要ります（`ingress`は`outside`、`destination`は`to`、`destination-ports`は`to-port`）。
- 届け先のホストがそのportから外へ出すときも、同じportから出ます。LANのほかのホストから`outside`のアドレスのそのportへ送っても届きます。
- 転送にしたportは、ルータ自身では使えなくなります（そのアドレスで待つBGPやDNSなど）。
- TCPとUDPは別です。両方を転送するときは二つ書きます。それぞれ64個までです。
- `ports`の範囲の中のportも転送にできますが、足したときにそのportをNATが持っていると（少し前まで使っていた場合を含みます）、そのプロトコルのNATの通信が一度切れます。範囲の外のportを使うと切れません。
- 転送を足すと、届け先のホストがそのportから前に張っていた通信は切れます。
- UDPの68番（`outside`がDHCPでアドレスをもらうとき）と、`outside`のアドレスで待つVXLANのportは転送にできません。
- 届け先が`outside`の今のアドレスと同じになった転送は、その間だけ働きません。
- MAP-Eでは`[[map-e.forward]]`に同じように書きます。`port`は、そのCEに割り当てられたportのどれかでなければなりません（ほかのportはCEに届きません）。`prefix`を書いているときは、割り当ての外のportを断り、割り当ての初めのほうをエラーに出します。`prefix-from`のときは、割り当てが分かってから、外れた転送だけを外してログに出します。CEのportはどれもNATの範囲の中なので、足したときにNATの通信が一度切れることがあります。

## firewall

- 規則が1つも無いと、全部通します。**IPv6では、外からLANへそのまま入れます。**
- 規則を1つでも書くと、どの規則も許さない通信は落とします。許した通信の戻りは通します。
- `protocol`は必ず書きます。`tcp`、`udp`、`icmp`（IPv4）、`icmpv6`のどれかです。
- ルータ自身は`rt-default`と書きます。ルータ宛ては`egress = "rt-default"`、ルータが出す通信は`ingress = "rt-default"`です。

LANから出る通信と、外から`lan.20`のWebサーバへの通信を許す例です。

```toml
[[firewall]]
action = "accept"
protocol = "tcp"
ingress = "lan"

[[firewall]]
action = "accept"
protocol = "udp"
ingress = "lan"

[[firewall]]
action = "accept"
protocol = "icmp"
ingress = "lan"

[[firewall]]
action = "accept"
protocol = "icmpv6"
ingress = "lan"

[[firewall]]
action = "accept"
protocol = "tcp"
ingress = "wan"
egress = "lan.20"
destination = "203.0.113.10/32"
destination-ports = "443"

# ルータ自身が出す通信。DNSの問い合わせとBGPに要る
[[firewall]]
action = "accept"
protocol = "udp"
ingress = "rt-default"

[[firewall]]
action = "accept"
protocol = "tcp"
ingress = "rt-default"

# 相手から張ってくるBGP
[[firewall]]
action = "accept"
protocol = "tcp"
ingress = "wan"
egress = "rt-default"
source = "198.51.100.10/32"
destination-ports = "179"
```

`ingress`と`source`を省くと、外からの通信にも当たります。LANだけに許すつもりの規則には、`ingress`を書きます。

## LANへのサービス

```toml
[[dhcp]]                 # DHCPのサーバ（Kea）
interface = "lan"
pool = "192.168.0.100-192.168.0.199"

[[ra]]                   # IPv6のRA。ホストが自分でアドレスを作る
interface = "lan"

[dns]                    # DNSのサーバ（Unbound）
upstream = ["192.0.2.53"]
```

- `[[dhcp]]`が配る既定のルータは、そのインターフェースのアドレスです。DNSサーバも、`[dns]`がそこで答えていれば同じです。
- `[dns]`は`[nat]`か`[map-e]`の`inside`で答えます。どちらも無いか、ほかでも答えるときは`listen`に書きます。
- `[dns]`の`upstream`と`upstream-from`を両方とも省くと、ルートのサーバから自分で引きます。
- `upstream-from`の送り手がDNSサーバを見失っても（リースやセッションが切れた、など）、最後に分かっていたサーバを使い続けます。新しいサーバが分かったら、そちらへ切り替えます。

## ルーティングのプロトコル

`[bgp]`、`[isis]`、`[ospf]`（IPv4）、`[ospf6]`（IPv6）があり、`routing-daemon`で選んだFRRかbird-rsが動かします。

```toml
[bgp]
as = 65001
networks = ["203.0.113.0/24"]  # 広告するのは、ここに書いたものだけ

[[bgp.neighbor]]
address = "198.51.100.10"
remote-as = 65002
```

ここに無いBGPの設定（直結していない相手など）は、`include`で指すファイルに、選んだデーモンの書き方でそのまま書きます。

`default`でないVRFのBGPは`[[bgp.vrf]]`に書きます。相手も経路もVRFごとに別で、VRFの間で経路は渡りません。`as`を省くと`[bgp]`のAS番号、`router-id`を省くとそのVRFの最初のIPv4アドレスです。`routing-daemon`がFRRのときだけ使え、bird-rsでは断ります。`include`のファイルでVRFのBGPに設定を足すときは（`[[bgp.vrf]]`に書いたVRFに限ります）、kernelでの名前（`vrf-<名前>`）で`router bgp 65010 vrf vrf-mgmt`と書きます。

```toml
[[bgp.vrf]]
name = "mgmt"
as = 65010
networks = ["192.168.0.0/24"]

[[bgp.vrf.neighbor]]
address = "192.168.0.10"
remote-as = 65020
```

EVPNは[`evpn-vxlan.toml`](../examples/evpn-vxlan.toml)を見てください。SRv6（`[srv6]`）とMAP-E（`[map-e]`）の項目は、`crates/config`の説明にあります。

## 設定のほかに要るもの

`[[dhcp]]`や`[bgp]`は、担当のプロセスが動いていないと効きません。systemdで動かすときは、使うものを`systemctl enable`し、経路を書くものは`ruster.env`の`RUSTER_RIBD_SOURCES`にも足します。

| 設定 | プロセス | `RUSTER_RIBD_SOURCES`に足すもの |
|---|---|---|
| `[[dhcp]]`、`[[dhcp6]]` | `ruster-kea`とKea | — |
| `[dns]` | `ruster-unbound`とUnbound | — |
| `[[dhcp-client]]` | `ruster-dhcpc` | `dhcpc:5` |
| `[[pppoe]]` | `ruster-pppoed` | `pppoed:5` |
| `[bgp]`など（frr） | `ruster-frr`とFRR | `frr:20:65000` |
| `[bgp]`など（bird-rs） | `ruster-bird`とbird-rs | `bird:20:65000` |

`confd:1`はいつも要ります。例: `RUSTER_RIBD_SOURCES="confd:1 dhcpc:5"`。置き方は[README](../README.md)の「動かす」にあります。
