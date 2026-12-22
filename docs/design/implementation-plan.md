# 実装計画

状態: 2026-11-10。設計図（この directory の他の文書）を、今のコードを土台にして実現する順番。

## 方針

- 今のコードを土台に作り変える。作り直しはしない。I/O層とパケット処理（NAT、firewall、ICMP、
  フラグメント）は設計のFEとほぼ重なり、実績がある。
- 最初に「骨組み」を作る。sim上で、FE、confd、ribd、neighdがメッセージでつながり、IPv4が端から端まで
  転送できるところまで。設計の中心（メッセージ形式、表の版の差し替え、受け渡し、プロセスの分け方）を
  ここで確かめる。
- 機能は骨組みに一つずつ載せる。骨組みができる前に機能を足さない。
- 進め方はAGENTS.mdのとおり。1 PRは非テストで500行程度まで。mergeはCIとレビューの結果を見てagentが判断する。
- 実装は一つのagentが通しで行う。独立レビューを頼むのは、unsafe、メッセージ形式、表の版の差し替え、
  NAT/firewallの状態に触るPRだけ。

## 今のコードの行き先

| 今のコード | 行き先 |
|---|---|
| `ruster-core`のパケット処理（`forwarding`、`nat44*`、`firewall*`、`icmpv4_error`、`ipv4_fragment*`など） | FE。そのまま使う |
| `ruster-core`のARP（`resolution.rs`、`resolution/announce.rs`、`arp_hold.rs`と、`forwarding.rs`内の学習、待たせ、再送） | neighdへ移す。FEには静的な近隣の表と解決依頼だけを残す |
| `ruster-core`の`io.rs`、`generated.rs` | FE。`PublicationQuiescence`は版の差し替え方が変わるので外す |
| `ruster-runtime` | FE。ARPの段階を外し、仕事と実行役の形へ |
| `ruster-control`の`activation.rs`、`publication.rs` | FE。設定全体からではなく、メッセージから表の版を作る形へ |
| `ruster-control`の`plan.rs`、`config_bridge.rs`と、`ruster-config` | confd |
| `ruster-config`の直結経路と静的経路の組み立て | ribd |
| `ruster-cli`の`run/`のうち起動、権限、seccomp、Landlock、systemd通知など | FEの実行ファイル |
| `ruster-cli`の`run/reload.rs`、`config_cmd.rs`、`plan_text.rs` | confdとCLI（制御のsocketに置き換わる） |
| `ruster-io-*` | FEのI/O層。そのまま使う |
| `ruster-io-sim`、`ruster-io-conformance`、`ruster-sim-scenario` | 試験の土台。`sim-scenario`の`apply`はメッセージに置き換える |
| `ruster-bench`の`hardware_protocol`、`hardware_artifact`、`hardware_plan`（約5,900行） | 削除候補（性能は北極星に入れないため） |

## 段階

### 段階0: 片付け（動作は変えない）

1. READMEを200行以内に縮める（済み）。
2. 見直し前の計画と運用の文書（`architecture-v0.2.md`、`development-plan-v0.2.md`、`runbook-m2.md`、
   `release-evidence/`）を削除する（済み）。進み具合はこの文書の一か所に書く。
3. `ruster-bench`のhardware benchmark一式を削除する（済み）。
4. 要件ID台帳（`requirements-v0.2.md`、842 ID）と`check-requirements.sh`を削除する（済み）。試験の名前と設計図で足りるようにする。

### 段階1: 骨組み

| 順 | PR | 中身 |
|---|---|---|
| 1-1 | CBOR | 使う範囲（整数、バイト列、文字列、配列、マップ、null、真偽値）の読み書き。新しいcrate `ruster-proto` |
| 1-2 | CoAPの枠組み | RFC 8323の枠組みの読み書き。最大メッセージ長の交換 |
| 1-3 | SIDと`.sid`ファイル | 最初の四つの表（`ietf-interfaces`、`ietf-ip`、`ruster-fib`、`ruster-neighbor`）のSIDと、`.sid`ファイルとの突き合わせの試験 |
| 1-4 | 表の版 | iPATCHの中身を、今の`Interface`、`LocalIpv4Binding`、`Route`、`Neighbor`へ変換し、表の版を作る。参照先が無いエントリは無効として持つ |
| 1-5 | 仕事と実行役 | `進める(時刻)`の形と実行役。workerを最初の仕事にする |
| 1-6 | FEの制御の口 | Unix socketでiPATCH、FETCH、PUT、resyncを受け、版を差し替える。差し替えで送信の完了を待たないようにする |
| 1-7 | 受け渡し | 受け渡しの役割、SOCK_SEQPACKETの固定ヘッダ、近隣の解決依頼の通知 |
| 1-8 | neighd（ARPだけ） | 解決依頼を受けてARP Requestを送り、応答を近隣の表へ書く。ルータのアドレスへのARPに応答する |
| 1-9 | ribd（静的と直結だけ） | 送り手からの経路の受け取り、選択、FIBへの書き込み、「送り終わった」 |
| 1-10 | confd（インターフェースとアドレスだけ） | 今のTOMLの読み込みをそのまま入力に使う（人が書く書き方は後で決める）。静的経路をribdへ渡す |
| 1-11 | 端から端までの試験 | 全プロセスを一つの実行役に載せ、socketpairでつないでsim上でIPv4を転送する。CEの再起動とFEの表の保持も確かめる |

#### 段階1の結果（2026-11-06）

全部merge済み（#359、#362〜#370）。`crates/e2e/tests/skeleton.rs`で、FE、confd、ribd、neighdが
Unix socketのメッセージでつながり、IPv4が両方向に転送され、各CEプロセス（と三つ同時）を止めて
起動し直しても転送が止まらないことを確かめている。

計画から変えた点:

- 受け渡しはSOCK_SEQPACKETではなくUnix datagram。インターフェースは番号でなく名前で示す。
- 標準モジュールの項目のSIDも、`.sid`ファイルが公開されていないので当面はローカルの番号。
- ARPはcoreのスイッチ（`with_arp_to_control`）でneighdへ渡している。coreからARPを消すのは段階2。
- neighdは再起動したときresyncせず、FEの近隣の表を引き継ぐ。
- 送り手の「送り終わった」は`POST c/sync-done`。

骨組みに入っていないもの:

- 学習した近隣の確かめ直しと期限切れ、FEやribdへの再接続、表の一部を共有する構造。

#### 実際のLinuxの上の骨組み（2026-11-07）

各プロセスは実行ファイルになった（`ruster-fe`、`ruster-ribd`、`ruster-neighd`、`ruster-confd`）。
FEはAF_PACKETの上で動き、confdはTOMLの設定ファイル（`crates/confd/src/file.rs`）を読む。
socketは`/run/ruster`の下の[`control-protocol.md`](control-protocol.md)の置き場所（`--run-dir`で変えられる）。
`sudo scripts/netns-skeleton.sh`が、netnsとvethでつないだ2台のホストの間をIPv4が両方向に
転送されることを確かめる。CIでは回していない。

- 起動の順番はFEが先。ほかのプロセスは相手のsocketができるまで10秒待つ。
- 接続が切れた書き手は1秒ごとにつなぎ直し、自分の表を全部送り直す（2-1）。netnsの試験で、
  ribd、neighd、confdを`kill -9`して起動し直しても転送が止まらないこと、FEを起動し直すと
  三つが表を埋め直すことを確かめている。
- FEは暇なとき1ms待つだけで回り続ける。待ち方はAF_XDPに替えるときに見直す。

### 段階2: 置き換え

骨組みが動いたら、今の作りを新しい作りに置き換える。

- `ruster run`を新しいFEの実行ファイルに替える（AF_XDP、AF_PACKET）。FEは設定ファイルを読まない。
- `ruster-core`からARPの処理を消す（neighdへ移した後）。
- SIGHUPでのTOMLの再読み込みを消す（confdへの反映に替わる）。

### 段階3以降: 機能

骨組みの上に[`tables.md`](tables.md)の表を一つずつ載せる。順番はagentが決める（AGENTS.md）。

#### できたもの（2026-11-10）

charterの「作るもの」は全部ある。項目ごとの、従う決まりと外している点（そのモジュールの`# Standards`。どのRFCの
どの節に沿うかはそこにだけ書く）と、確かめている試験は次の二つの表のとおり。試験は、RFCなどの決まりの
フィールドの並びから手で組んだ入力と、決まりの値から出した期待値を使う。

FEとCEの基本:

| 作るもの | `# Standards`のあるモジュール | 確かめている試験 |
|---|---|---|
| IPv4とIPv6の転送 | core `forwarding.rs`、`route.rs`、`ipv6.rs` | io-sim `acceptance`、`ipv4_property_model`、`ipv6`。netns `skeleton` |
| VRF | confd `file.rs` | io-sim `vrf`。netns `vrf`、`vrf-vlan`、`vrf-firewall` |
| VLAN | core `vlan.rs` | io-sim `vlan`。netns `vlan`、`vlan-nat`、`vrf-vlan` |
| NAT44 | core `nat44.rs`、`nat44_ipv4_id.rs`、fe `nat.rs` | io-sim `nat44_*`、`nat_frag`、`nat_services`。fe `fe.rs`。netns `nat`、`vlan-nat`、`pppoe-nat` |
| MAP-Eのポートの範囲 | core `port_set.rs`、confd `file.rs` | netns `map-e`、`map-e-pppoe`、`map-e-pd` |
| ポートの転送（NATの固定の対応） | core `nat44_static.rs`、`nat44.rs`、fe `build.rs`、`nat.rs`、confd `file.rs`、`delegated.rs` | io-sim `nat44_udp`、`nat44_tcp`、`nat44_hairpin`、`nat44_icmpv4_errors`、`nat44_filtering`の固定の対応の試験。fe `fe.rs`。confd `file.rs`、`pppoe.rs`、`delegated.rs`。netns `nat`、`map-e` |
| TCPのMSSの書き換え | core `tcp_mss.rs`、fe `build.rs`、confd `file.rs` | core `tcp_mss.rs`の試験。io-sim `tcp_mss`、`nat44_tcp`の`the_mss_of_a_translated_syn_and_syn_ack_is_lowered_with_a_right_checksum`。fe `fe.rs`の`an_interface_s_tcp_mss_lowers_the_mss_of_connections_through_it`、`a_second_worker_hands_over_what_gets_its_mss_lowered`。confd `file.rs`。netns `pppoe-nat`、`map-e` |
| ジャンボフレーム（MTUは9216まで。AF_XDPは3826まで） | proto `table.rs`（`MAX_MTU`）、confd `file.rs`、`kernel.rs`、fe `lib.rs`（`fits_the_ports`）、`fragments.rs`、`bin/ruster-fe/af_packet.rs` | confd `file.rs`の`an_interface_may_have_a_jumbo_mtu`、`isis_ospf.rs`の`the_kernel_devices_have_the_mtu_of_their_interfaces`。fe `bridge.rs`の`an_mtu_its_port_cannot_carry_is_refused`、`fe.rs`の`the_router_s_own_traffic_is_as_large_as_its_largest_link_carries`。core `punt.rs`の`isis_pdus_are_picked_out_on_their_interface`（1500を超えるIS-ISのhello）。netns `jumbo`、`isis-jumbo` |
| `ruster show`の数（捨てた理由ごと、firewall） | proto `table.rs`（`Counter`）、fe `lib.rs`（`DropCounts`、`Counts`）、`firewall.rs` | proto `tests/table.rs`の`a_counter_round_trips_and_its_names_are_checked`。fe `fe.rs`の`dropped_packets_are_counted_by_reason_and_shown`、`the_counts_of_every_worker_are_shown_as_one`、`the_firewall_s_counts_are_shown_while_it_has_rules`。netns `nat` |
| 状態を持つfirewall | core `firewall.rs`、`firewall6.rs` | io-sim `stateful_firewall`、`firewall_ipv6`。netns `firewall6`、`dslite-firewall6`、`vrf-firewall`、`nat` |
| フラグメント | core `ipv4_fragmentation.rs` | io-sim `ipv4_fragmentation*`、`nat_frag`。netns `vlan`、`nat`、`pppoe`、`pppoe-nat`、`dslite` |
| ICMPとICMPv6のエラー | core `icmpv4_error.rs`、`ipv6.rs` | io-sim `icmpv4_*`、`nat44_icmpv4_*`。netns `skeleton`、`vlan`、`vlan-nat` |
| トンネル（MAP-E、DS-Lite） | core `tunnel.rs` | io-sim `tunnel`。netns `dslite`、`dslite-firewall6`、`map-e`、`map-e-pppoe` |
| PPPoEの包み | core `pppoe.rs` | io-sim `pppoe`。netns `pppoe`、`pppoe-nat`、`map-e-pppoe` |
| ルータ宛て通信の分類、流量制限、TUN | fe `local.rs` | io-sim `local_to_control`、`kernel`。fe `fe.rs`。netns `skeleton`、`nat`、`pppoe` |
| confd、ribd、neighd | confd `file.rs`、ribd `lib.rs`、neighd `lib.rs`、`nd.rs` | 各crateの試験、e2e `skeleton`。netns `skeleton` |
| I/O層（AF_XDP、AF_PACKET、sim） | — | io-sim `backend_conformance`。netnsの全部を両方のbackendで |
| メッセージ形式 | proto `session.rs`、`table.rs` | proto の試験 |

ルータ箱としての組み立てと、L2、トンネル、SRv6（2026-11-10に足したもの）。試験の欄は、ファイルと、
決まりの値で確かめている主な試験と、その中身。

| 作るもの | `# Standards`のあるモジュールと、主な外している点 | 確かめている試験 | netns |
|---|---|---|---|
| L2のブリッジとIRB（IEEE 802.1Q。RFCではない） | core `bridge.rs`、confd `bridge.rs`。spanning treeは無い。VLANごとに一つのブリッジ | core `bridge.rs`の`learns_forwards_floods_and_filters`（学習、転送、フラッディング、来たポートへは返さない）、`entries_age`（既定300秒の境目）、`a_frame_from_an_address_restarts_its_ageing`、`multicast_is_flooded_and_never_learned`、`the_reserved_block_ends_at_0f`（01-80-C2-00-00-00〜0Fは中継しない）。fe `tests/bridge.rs`（IRB、VLANのメンバー、移動とエージング、promiscuous、リンク。出口のメンバーのMTUは`a_frame_longer_than_the_member_it_goes_out_of_is_dropped`、`a_packet_routed_out_of_the_irb_is_not_sent_to_a_member_it_is_too_long_for`、`a_vlan_member_is_checked_by_its_own_mtu_without_the_tag`。ポートが運べないMTUを断ることは`an_mtu_its_port_cannot_carry_is_refused`）。confd `tests/bridge.rs`（エージングの範囲10〜1000000秒） | `bridge` |
| VXLAN | core `overlay.rs`、confd `vxlan.rs`。送り先は設定のVTEPだけ。IPv6でもUDPのchecksumは0にしない。外側をフラグメントしない | core `overlay.rs`の`vxlan_wraps_in_ipv4_with_checksum_zero_and_a_hashed_port`（ヘッダのバイト、Iフラグ、port 4789）、`vxlan_over_ipv6_has_a_udp_checksum`、`vxlan_reserved_bits_are_ignored_on_receipt`（Iフラグの無いものは捨てる）、`vxlan_vni_takes_all_24_bits`、`vxlan_source_ports_stay_in_the_dynamic_range`（49152〜65535）。fe `tests/vxlan.rs`（VTEPへのフラッディング、VTEPからのものを他のVTEPへ流さない）。confd `tests/vxlan.rs`（VNIの範囲） | `vxlan`（相手はLinuxのvxlan。外側IPv4とIPv6） |
| EtherIP | core `overlay.rs`、confd `etherip.rs`。受けたヘッダのreservedは見ない。フラグメントしない | core `overlay.rs`の`wraps_in_ipv4_with_df_and_a_checksum`、`wraps_in_ipv6`、`etherip_takes_version_3_only`（0〜15のうち3だけ）、`unwraps_from_the_remote_end_only`。fe `tests/etherip.rs`の2本 | `etherip`（相手もruster。外側IPv4とIPv6） |
| SRv6 | core `srv6.rs`、confd `srv6.rs`。SIDはdefault VRFだけ。SIDへのフラグメントは捨てる。HMACは見ない。外側をフラグメントしない | io-sim `srv6.rs`: End、End.X、End.DT4、End.DT6の手順（`segments_left_picks_the_segment_at_its_new_value`、`segments_left_one_above_last_entry_is_followed`、`the_hop_limit_is_checked_before_the_header`）、Parameter Problemのcodeとpointer（Segments Leftの43、前に拡張ヘッダがあるときの51、上位ヘッダの40、80、88、Segments Leftが残るEnd.DT4とEnd.DT6）、Time Exceeded。io-sim `srv6_encap.rs`: H.EncapsのSRHのバイト、H.Encaps.Red（`reduced_with_two_segments_lists_only_the_second`、一つならSRH無し）、包んで長すぎるときのPacket Too Big。fe `tests/srv6.rs`: DFの無いIPv4は切ってから包む、DFありはFragmentation Needed（MTU 1460）、End.DT46、End.DX4、End.DX6（経路を引かずに次の転送先へ、Segments Leftが残るとParameter Problem）。confd `tests/srv6.rs` | `srv6`（相手はLinuxのseg6。End.DT46、End.DX4、End.DX6も） |
| IS-ISとOSPFのTAP | fe `tap.rs`、confd `isis_ospf.rs`、frr `isis_ospf.rs`。default VRFだけ。broadcastとpoint-to-pointだけ。プロトコルはFRR | fe `tap.rs`の`the_ranges_end_where_the_standards_say`（LLCと長さの境目1500/0x0600、224.0.0.0/24、fe80::/10）。fe `tests/tap.rs`の4本。confd `tests/isis_ospf.rs`（NET、metric、cost、router IDの範囲）。frr `tests/conf.rs`の`isis_and_ospf_are_written_on_the_tap_devices`、`is_is_on_an_interface_without_ipv6_carries_ipv4_only_and_passive_forms_no_adjacency` | `isis`、`ospf`（v2とv3、point-to-pointとbroadcast） |
| 再帰の次の転送先 | ribd `resolve.rs`。結果をBGPへは返さない（FRRのzebraが持つ） | ribd `resolve.rs`の試験（最長一致、自分自身やその下の経路で解決しない、loop、深さ、VRF、`an_ipv6_next_hop_is_resolved_the_same_way`、`several_next_hops_of_the_match_are_all_kept_in_order`）。ribd `tests/ribd.rs`の`a_gateway_route_is_resolved_and_follows_the_routes_it_goes_through` | `bgp`（multihopの近隣） |
| 全体の設定（`ruster.toml`とlockの形） | config `lib.rs`、confd `file.rs`。lockはYANGのインスタンスではなくTOML。決まりは[`router-box.md`](router-box.md) | config `tests/lock.rs`（lockの形の読み戻し、全部のkeyが要る、別の版は断る）、`tests/resolve.rs`（既定値の埋め方）、`tests/secrets.rs` | 全部（`ruster apply`で設定を渡す） |
| 版、差分、confirm、候補の確認 | confd `apply.rs`、`diff.rs`、`part.rs`。confirmの期限は分。persist-idとcancel-commitは無い。候補の確認にはFE、neighd、ribdも加わる（`c/check`）。FEはNATの通信が切れるかも答える | confd `tests/apply.rs`（版、rollback、断られたら前へ戻す、期限内のconfirm、期限後のconfirmは5.03、confdの起動し直し）、`tests/versions.rs`、`tests/diff.rs`（POSIXの`diff -u`の範囲）、`tests/part.rs`（一つでも候補を断れば誰にも送らない）、`tests/apply.rs`の`what_the_fe_refuses_when_asked_is_not_sent`、proto `tests/session.rs`の`a_check_answers_for_a_candidate_and_changes_nothing`、fe `tests/bridge.rs`の`a_candidate_is_checked_without_being_used`、fe `tests/fe.rs`の`a_check_says_what_becomes_of_the_nat_s_mappings`、`tests/refused.rs` | `commit` |
| Unboundの橋渡し役 | unbound `lib.rs`。DNSはUnboundが行う | unbound `tests/unbound.rs`（access-controlは聞くプレフィックスだけ、上流の順、断られたら元のファイルへ戻す） | `dns`、`dhcpc`、`pppoed` |
| Keaの橋渡し役とDHCPv4のリレー | kea `relay.rs`、`settings.rs`。giaddrが入っているものとoption 82が付いているものは捨てる。hopsの上限は4 | kea `tests/relay.rs`の`a_request_gets_giaddr_a_hop_and_the_circuit`（バイト単位。option 82はEndの直前）、`a_request_at_the_hops_threshold_is_relayed`、`requests_that_cannot_be_relayed_are_dropped`、`a_reply_goes_to_the_client_without_option_82`、`option_82_is_taken_out_of_a_reply_wherever_it_is`、`a_request_that_option_82_would_make_too_long_is_relayed_without_it`、`a_reply_is_broadcast_when_the_client_asks_or_has_no_address` | `dhcp` |
| DHCPv6のリレー | kea `relay6.rs`、`settings6.rs`。他のリレーからのRelay-forwardは捨てる（hop-countは常に0） | kea `tests/relay6.rs`の`a_client_message_is_relayed_with_the_link_and_the_client`（Relay-forwardの型12、hop-count、link-address、peer-address、Interface-Id、option 79）、`every_client_message_type_is_relayed_unchanged`、`a_relay_reply_goes_to_the_client`、`every_server_to_client_type_is_passed_to_the_client`、`a_relay_reply_for_another_link_or_broken_is_dropped` | `dhcp6` |
| FRRの橋渡し役（FPM、BGP、IS-IS、OSPF） | frr `fpm.rs`、`routes.rs`、`server.rs`、`conf.rs`、confd `bgp.rs`。FPMの枠はFRRの形でRFCではない。中はnetlinkの経路のメッセージ。main tableと、BGPのあるVRFのtable。RTA_NH_IDは断る | frr `tests/fpm.rs`（FRR 10.5の実際のフレーム、`the_fpm_length_counts_its_own_four_bytes`、`attributes_are_aligned_to_four_bytes_and_unknown_ones_are_passed_over`、`ipv6_routes_with_rtnexthops_and_deletes`、`rtm_type_and_rta_table_take_linux_s_values`、`lengths_that_do_not_fit_are_refused`）、`tests/routes.rs`、`tests/server.rs`、`tests/conf.rs`（明示のpolicy）。confd `tests/bgp.rs`（AS 0、23456、4294967295は断る）。VRFごとのBGPはfrr `tests/routes.rs`の`the_routes_of_a_vrf_s_table_are_that_vrf_s`、`tests/conf.rs`の`bgp_in_a_vrf_is_written_with_the_vrf_s_device`、netns `bgp-vrf` | `bgp`、`isis`、`ospf` |
| PPPoEの制御: Discovery | pppoed `discovery.rs`。待ちは2秒から32秒まで倍に | pppoed `tests/discovery.rs`の`codes_and_tags_are_those_of_rfc_2516`、`hand_built_pado_gives_the_padr_byte_for_byte`（PADIからPADTまで手で組んだバイト列。Host-Uniq、AC-Cookie、Relay-Session-Idを返す）、PADIとPADRの送り直し、合わない申し出を捨てる | `pppoed`、`pppoe-nat` |
| PPPoEの制御: LCPと状態機械 | pppoed `fsm.rs`、`lcp.rs`、`session.rs`。PassiveとRestartの選択肢は無い | pppoed `tests/fsm.rs`の`every_cell_of_the_rfc_1661_transition_table`（遷移表の125の欄の動作と次の状態）、`limits_are_those_of_rfc_1661`（3秒、Max-Terminate 2、Max-Configure 10、Max-Failure 5）。`tests/lcp.rs`（MRU 1492、Magic-Numberのloopback、Echo、Protocol-Reject）。`tests/ppp.rs`の`protocol_numbers_and_codes_are_those_of_the_rfcs` | `pppoed`、`pppoe-nat` |
| PPPoEの制御: PAPとCHAP | pppoed `auth.rs`。PAPは10回まで | pppoed `tests/auth.rs`（PAPのRequestのバイト、CHAP MD5を固定の値と比べる、Success/Failureは最後のidだけ） | `pppoed`、`pppoe-nat` |
| PPPoEの制御: IPCPとIPv6CP | pppoed `ipcp.rs`、`ipv6cp.rs`。VJの圧縮は断る | pppoed `tests/ncp.rs`（IP-Address、DNSの129と131をNakで埋める、Interface-Identifier、両方0なら断る）、`tests/writer.rs` | `pppoed`、`pppoe-nat` |
| DHCPv4のクライアント | dhcpc `client4.rs`、`dhcp4.rs`、`frame.rs`。ARPでの確かめとINIT-REBOOTは無い。overload（52）は読まない | dhcpc `tests/client4.rs`の`a_discover_follows_table_5`、`a_request_in_selecting_repeats_the_discovers_xid_and_secs`、`requests_in_requesting_are_sent_again_as_section_4_1_says`（4、8、16秒±1秒）、`renewing_and_rebinding_wait_half_the_time_left_but_at_least_60_s`、`t1_and_t2_from_the_server_are_used`（既定はリースの0.5と0.875）、`decline_and_release_follow_table_5`。`tests/dhcp4.rs`（オプションの形）、`tests/frame.rs` | `dhcpc` |
| DHCPv6のクライアント（プレフィックスの委任） | dhcpc `client6.rs`、`dhcp6.rs`、`values.rs`。最初のAdvertiseを待たずに取る。Confirm、Reconfigure、Rapid Commitは無い | dhcpc `tests/client6.rs`の`solicits_are_sent_again_as_section_15_says`、`the_first_solicits_rt_is_strictly_above_irt`、`requests_are_sent_again_with_req_timeout_and_req_max_rt`、`renews_and_rebinds_are_sent_again_with_their_timeouts`、`every_option_request_asks_for_sol_max_rt`、`a_sol_max_rt_option_becomes_solicits_mrt`、`the_ia_pd_asked_for_has_the_section_21_21_layout`、`zero_t1_and_t2_are_the_clients_to_choose`、`messages_without_the_right_identifiers_are_dropped`。confd `tests/delegated.rs`（委任からLANの/64、RA、MAP-EのCE） | `dhcpc`、`map-e-pd` |
| LANへのRA | neighd `ra.rs`、config `lib.rs`、confd `ra.rs`。RSへの答えは常にマルチキャスト。最後のRAは3秒おき | neighd `ra.rs`の`the_advertisement_has_every_field_and_option`（フレーム全部のバイト）、`unsolicited_ones_go_at_random_intervals_the_first_three_sooner`（最初の三つは16秒以内）、`solicitations_are_answered_soon_but_not_within_three_seconds`（0〜500ms、前のRAから3秒）、`the_rdnss_option_carries_every_server`（RDNSSの長さ）。neighd `tests/ra.rs`の3本。config `tests/ra.rs`（Minは0.33×Max）。confd `tests/ra.rs`（値の範囲） | `ra`、`dhcp6` |

試験で見つかり直した、決まりから外れていた点: DHCPv4のリレーが、option 82を足すとMTUを超えるときも足していた
（#775）。DHCPv4のクライアントのREQUESTの`secs`がDISCOVERと違った。DHCPv6のクライアントの最初のSolicitの待ちが
IRTちょうどになりえた。Option RequestにSOL_MAX_RTが無かった（#779）。

netnsの試験は29本で、全部をAF_XDPとAF_PACKETの両方で回す（`scripts/netns-all.sh`）。2026-11-10の結果:

29本×2のbackendの58回が全部通った（main 9aca396）。構成は`bgp`、`bridge`、`commit`、`dhcp`、`dhcp6`、`dhcpc`、`dns`、`dslite-firewall6`、`dslite`、`etherip`、`firewall6`、`isis`、`map-e-pd`、`map-e-pppoe`、`map-e`、`nat`、`ospf`、`pppoe-nat`、`pppoe`、`pppoed`、`ra`、`skeleton`、`srv6`、`vlan-nat`、`vlan`、`vrf-firewall`、`vrf-vlan`、`vrf`、`vxlan`。

#### 残り

charterの「作るもの」のうち、まだ無いもの。次の順に作る。家庭や拠点の回線ですぐ要るものが先、
形を決める必要があるものが後。

1. bird-rsでのVRFごとのBGP（FRRでは動く）。bird-rsの`protocol ruster`は一つのVRFの経路しか渡せないので、
   bird-rsの側を先に変える必要がある。
2. 外から設定を入れるAPIと、数を外の監視のソフトへ出す仕組み。形と相手のソフトをownerと決めてから作る。
3. AF_XDPで3826を超えるMTU。UMEMの1区画（4096バイト）に入らないフレームを運ぶには、複数の区画に
   またがる受け渡しか大きい区画が要り、unsafeの部分を作り直すことになる。

FRRからFPMでSRv6の経路（`seg6local`と`seg6`のencap）を受けることは、charterに無く、作らない。

#### SRv6とVXLAN

全部できた。FPMでFRRからSRv6の経路を受けることは作らない。SRv6とVXLANのbacklogの残りは、ほかの
backlogと同じく、使う場面が出たものから片付ける。

#### EVPN

ルーティングデーモン（bird-rsなど）がEVPNを話し、rusterはそのL2の転送を受け持つ。ruster側は全部できた
（`docs/design/overlay.md`の7.）。ルーティングデーモンとつなぐには、そちらが表`ruster-evpn`へ書き、FEの状態の
`learned-entry`をobserveする。EVPNのbacklogの残りは、ほかのbacklogと同じく扱う。

#### bird-rsの橋渡し役

`ruster-bird`を作る。全体の設定の`[bgp]`、EVPN、`[isis]`、`[ospf]`、`[ospf6]`の部分からbird-rsの設定を作って反映し、
bird-rsをribdの送り手とFEの状態の読み手につなぐ（bird-rsの`protocol ruster`）。FRRの橋渡し役と同じ形にし、
IS-ISとOSPFはFRRと同じTAPで動かす。設計は`router-box.md`の「bird-rs（`ruster-bird`）」。BGP、EVPN、IS-IS、OSPFの
全部ができた。残りは`backlog`のissue（#902など）と同じく扱う。

#### 経路や通信の数が増えたとき

FRRの橋渡し役は100万経路まで受ける。2026-11-10に測ると、FEは表が大きいと更新に時間がかかり、その間は
転送も止まっていた。2026-11-11までに次を直した。数字はsimの上、release build。

- 転送を止めない: 表の接続と表の版の作成を、転送と別のthreadで行う（#787、#788、#790）。128,000経路を
  入れている間のworkerの一回りの最長は133msから0.33ms。CEへの応答は、workerが新しい版を使い始めてから返す。
- FEが経路1本の変更にかける時間: 表の検証の2乗を消し（#784）、`Store`を写すのをやめ（#792）、探す表だけを
  読み（#793）、経路だけの変更は前の経路の一覧に変更分だけを当てる（#794）。

  | 経路の数 | 最初 | 今 |
  |---|---|---|
  | 32,000 | 365ms | 2.6ms |
  | 128,000 | 137ms（#784の後） | 13ms |
  | 512,000 | 測っていない | 53ms |

- ribdが経路1本の変更にかける時間: sourceの変更で触れた経路だけを見る（#795）。128,000経路で294msから
  0.2ms（経路数によらない）。gatewayだけで書かれた経路があるときは、今までどおり全部を見る。
- IPv6の経路と近隣を二分探索で引く（#785）。

FEに残っているのは経路数に比例する部分（lookup-vrfの展開のための写し、coreの表の検証と索引の作り直し）。
2026-11-11にBGPのフルルートの大きさで測ると、更新だけでなく転送も遅い。IPv4の/24経路、宛先は全経路に
散らした乱数、release build。

| 経路の数 | 検索1回 | 経路1本の変更（FE） | 全経路を1,000本ずつ入れる |
|---|---|---|---|
| 4,096 | 50ns | 測っていない | 測っていない |
| 131,072 | 193ns | 20ms | 1.8秒 |
| 1,048,576 | 494ns | 175ms | 86秒 |

検索が遅いのは、二分探索が20段になり、索引（29MB）がCPUのキャッシュに載らないため。検索だけで1コア
毎秒200万パケットが上限になる。測り方は`lookup_timing_up_to_a_full_table`（core）と
`build_timing_up_to_a_full_table`（fe）。

そこで、経路の表を設計図の「前の版と一部を共有する木」に替える（2026-11-11 owner決定）。

木の形は、100万経路で候補を測って決めた（検索1回。上が/24を並べた表、下が長さを混ぜて散らした表）。

| 形 | /24を並べた表 | 長さを混ぜた表 |
|---|---|---|
| 今の区間の二分探索 | 236ns | 237ns |
| 8bitずつ4段の木 | 34ns | 55ns |
| 16bit、8bit、8bitの3段の木 | 26ns | 42ns |
| 上16bitは表、その下は区間の二分探索 | 78ns | 95ns |
| 長さごとのハッシュ | 61ns | 807ns |

長さごとのハッシュは、長さが混ざると何度も引くことになり遅い。木の二つを実装して比べ、8bitずつ4段にした。

| 100万経路 | 16、8、8bitの3段 | 8bitずつ4段 |
|---|---|---|
| 検索1回 | 25ns | 31ns |
| 前の版を残して経路1本を変える | 0.45ms | 0.01ms |
| 経路が無い表の大きさ | 256KB | 1KB |

3段は最初の節が65,536個分あり、どんなに小さい表でも256KBを使い、版ごとに写す。VRFが多い構成で重いので、
検索が2割遅い4段を取った。

そのうえで節の中を詰めた。節は「そこで終わる経路の一覧」と「1byteの値256通りそれぞれが、一覧の何番目に
当たるか」だけを持つ（OpenBSDの経路表と同じ考え方）。番号は2byteなので節は小さく、経路そのものも節の中に
ある。アドレスを1byteずつ読むので、IPv4（4byte）とIPv6（16byte）で同じ木（`RouteTree`）を使える。
`route_tree_timing_up_to_a_full_table`で測ると次のとおり。

| | 検索1回 | メモリ | 前の版を残して経路1本を変える |
|---|---|---|---|
| IPv4、/24を100万経路 | 20ns | 11MB | 0.006ms |
| IPv6、/48を26万経路 | 22ns | 2.7MB | 測っていない |

IPv4もIPv6も検索はこの木で引く。表全体で測ると、100万経路で検索1回494nsが70ns前後、4,096経路で50nsが
11ns（`lookup_timing_up_to_a_full_table`）。

表を作る側も、変更した経路だけを木に当てる。coreの表（`ValidatedForwardingOwner`、`Ipv6Fib`）は経路表を
前の版と共有でき、FEは経路だけの変更では、前の版の経路表に変更分だけを当てる。connectedな経路の端や
gatewayの集合も、経路を足し引きするたびに保つ（`Ipv4Routes`）。`build_timing_up_to_a_full_table`で測ると
次のとおり（gateway経由の/24経路、release build）。

| 経路の数 | 経路1本の変更（前） | 今 | 全経路を1,000本ずつ入れる（前） | 今 |
|---|---|---|---|---|
| 131,072 | 20ms | 0.05ms | 1.8秒 | 0.9秒 |
| 1,048,576 | 175ms | 0.05ms | 86秒 | 8.0秒 |

変更分だけで済むのは、インターフェースを作ったり変えたりする表（インターフェース、トンネル、ブリッジ）と
lookup-vrfの経路そのものに触れない変更（#815、#816、#819）。lookup-vrfの経路があるときは、変わった経路が
lookupを通して届く先だけを作り直す。100万経路とlookup-vrfのあるVRFで、経路1本の変更は0.09ms。
インターフェースが変わったときと、lookup-vrfの経路が変わったときは、全部の経路から作り直す（100万経路で
1秒前後）。

100万経路を1,000本ずつ入れる時間は、CEとの間でアドレスを文字にする処理と変更の並べ直しを軽くして
5.2秒（#817）。残りは表の保存（`BTreeMap`への追加）と変更の読み取り。

その後の残りは、workerを複数にすること（下の「workerを複数にする」、2026-11-12 owner決定）。
NATとfirewallの状態の数は、`ruster-fe`の`--nat-mappings`、`--nat-sessions`、`--firewall-states`で
起動時に決める。

### workerを複数にする

パケットはコピーせずに渡す（2026-11-12 owner決定）。AF_XDPでは、全部のポートとqueueで一つのUMEM
（NICと共有するbufferの領域）を使い、socketごとに自分の区画を持つ。別のポートへの送信と、workerの間の
受け渡しは、bufferの番号を渡すだけになる。AF_PACKETとsimは、もともとkernelとの間でコピーするので、
コピーのままにする。モードの違うNIC（zero-copyにできるものとできないもの）は一つのUMEMに入れられないので、
その間だけは今までどおりコピーする。

1. I/O層。
   - socketが他のsocketのUMEMの区画を使えるようにする（済み）。
   - 同じUMEMのポートの間では、受信したbufferをそのまま出口のポートから送る（済み）。FEは最初のポートで
     全ポート分のUMEMを登録し、残りはそこに参加する。参加できないポートは自分のUMEMで開く。
   - 一つのNICの複数のqueueにsocketを付ける。XDPのプログラムはNICに一つで、queueごとのsocketへ回す（済み）。
   - socketを開いた後で別のスレッドへ渡せるようにする（済み）。socketは起動時にまとめて開き、worker iには
     全NICのqueue iのsocketを渡す。アダプタは今の作り（NICごとに一つのsocket）のまま、workerごとに一つ持つ。
2. 「受け渡し」（CEのsocketとTUNの読み書き）をworkerから分ける（済み、#831〜#833）。kernel、TAP、
   制御プロセスへの書き込みは受け渡しのthreadで行う。読む側は、kernelからのパケットがNATの持ち主の
   workerを通る必要があるので、worker 0に残す。
3. 表の版を全部のworkerへ届ける（済み、#834、#837）。workerは版の表を`Arc`で持ち、移った後の古い版は
   制御側で放す。全workerが移ってからCEへ応答する。
4. workerを複数動かす（済み、#836、#837）。worker 0以外は、状態の要らないパケット（firewallが無く、
   NATが手を付けず、ブリッジを通らない転送）だけを自分で送り、それ以外は全部worker 0へ渡す
   （2026-11-13 owner決定）。NATやfirewallやブリッジの設定では速くならないが、動きは今と同じ。
5. 状態の持ち主を決めて、workerの間で渡す（firewall、NAT、フラグメントの組み立て、解決待ちの順）。
   持ち主の計算に使うhash関数は、ここに入る前に決める。
6. workerの数、固定するコア、待ち方を起動時の引数にする（済み、#838と次のPR）。`ruster-fe --workers N`
   （AF_XDPだけ）、`--cpus A,B,...`（workerごとのCPU。system callはI/O層の`pin_current_thread`、
   2026-11-14 owner決定）、`--busy-poll`（待たずに回り続ける）。省いたときはworker一つで、待つ。

5.は、`--workers`の効果を複数queueのNICの実機で測り、worker 0が詰まると分かってから決める
（2026-11-14 owner決定）。

FEの一回りと表の切り替えで、手の入っていなかった所は測って直した（#813〜#823、2026-11-13）。sim、
release buildで、パケットの無い一回り0.23µs、素のIPv4の転送が1パケット約450ns（`ruster-bench`のcoreだけで
約350ns）、FE全体で経路1本の変更が約65µs（経路数によらない）。

FEの中は性能のために作り替えてよい（2026-11-13 owner決定、charterの改訂は#825）。

転送するだけのIPv4は短い判定で送る（`plain_ipv4.rs`、#826〜#828）。副作用の無い確認を今の判定と同じ関数で
先に行い、少しでも外れたら今の判定へ回す。firewallかNATがあるときは、確認が全部通ってから今の判定と同じ
関数でfirewallの計画、またはNATの内から外への変換を行う。外から内の変換、firewallとNATの両方がある設定、
ICMPは今の判定のまま。`ruster-bench`のcoreだけ、1パケット、32個まとめで次のとおり。

| 場合 | 前 | 後 |
|---|---|---|
| NATもfirewallも無い | 338ns | 148ns |
| firewallの確立した通信 | 約735ns | 約490ns |
| NATの内から外の確立した通信 | 約750ns | 約690ns |

測って、今は触らないもの:

- VRFが多いとき、一回りごとにVRFごとの`ForwardingSnapshot`を作り直す（VRF 64個で1回り約1.8µs、負荷が
  あるときは1パケット約25〜50ns）。版の表を借りる値なので持ち越せない。数バッチで使い回す形を試したが、
  差が計測のぶれより小さかった。持ち越すには`unsafe`（今はcrateで禁止）、外部crate、workerの作り替えの
  どれかが要る。
- NATとfirewallの状態を引く鍵付きhash（SipHash）。表を攻撃で偏らせないためで、NATの通信の約1割。
  NATの側の回す回数を定数にしても速くならなかった。
- NATの変換の判定そのもの（計画、runtimeによる確認、確定）。時間が細かく分かれていて、際立つ所が無い。
- IPv6の転送。短い判定が無くても1パケット約145ns（sim、coreだけ）で、IPv4の短い判定と同じくらい。
- `--one-thread`のときのCEとの接続の読み出し（接続ごとにsyscall）。既定では制御は別スレッドで、転送の
  workerは読まない。

組み立ての作りは[`router-box.md`](router-box.md)、L2とトンネルとSRv6の作りは[`overlay.md`](overlay.md)にある。

今は作らないもの（2026-11-08 owner決定）: マルチキャスト（MLDを含む）、ルータのlink-localへのND以外の通信
（IS-ISとOSPFがTAPで受けるものを除く）。
外れている点として、それぞれのモジュールの`# Standards`に書く。

## 気をつけること

- 今のパケットのleaseは`Rc`で`Send`できない。workerの間でbufferを渡すときは、leaseそのものではなく、
  I/O層が作る「渡すための値」（AF_XDPではbufferの番号）を渡す。
- 一つのUMEMを使うsocketは、engineを作る前に全部開く。閉じたsocketの区画は使い回さない。
  ポートを動いている間に足す、開き直す、が要るようになったら直す。
- `forwarding.rs`には約20個の`forward_batch_with_*`の入口がある。ARPを外すときに一つにまとめる。
- ARPは、待たせたパケットを通じてフラグメントやNATの状態とも絡んでいる。外す順番を間違えると
  転送が壊れるので、段階2で外す前に試験を揃える。
- 設計図と食い違う実装上の事情が出たら、コードを合わせるのではなく、まず設計図を直してownerに確認する。
