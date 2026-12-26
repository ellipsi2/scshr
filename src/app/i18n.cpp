#include "app/i18n.h"

#include <atomic>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace scshr::app {
namespace {

std::atomic<Lang> g_lang{Lang::En};

// English → Korean, Japanese. Keep the placeholders, "&" accelerators and <a></a> links of the English
// text (tests/test_i18n.cpp checks that). macOS and Windows names follow Apple's and Microsoft's own
// translations (시스템 설정 > 일반 > 공유 / システム設定 > 一般 > 共有, 화면 공유 / 画面共有, ...).
const Translation kCatalog[] = {
    // ── setup window (scshr.rc IDD_SETUP and gui.cpp) ─────────────────────────────────────
    {"Set up scshr", "scshr 설정", "scshr のセットアップ"},
    {"Choose your Mac", "Mac 선택", "Mac を選択"},
    {"Macs on this network with Remote Login turned on.", "이 네트워크에서 원격 로그인이 켜져 있는 Mac입니다.",
     "このネットワーク上で、リモートログインがオンになっている Mac です。"},
    {"Looking for Macs...", "Mac을 찾는 중...", "Mac を探しています..."},
    {"<a>Not listed? Enter an address</a>", "<a>목록에 없나요? 주소 입력</a>", "<a>一覧にない場合は、アドレスを入力</a>"},
    {"Mac address", "Mac 주소", "Mac のアドレス"},
    {"Your account on the Mac", "Mac의 내 계정", "Mac のアカウント"},
    {"Your account on {0}", "{0}의 내 계정", "{0} のアカウント"},
    {"Password", "암호", "パスワード"},
    {"Also use this account to connect (the password is kept in Windows Credential Manager)",
     "이 계정으로 연결에도 사용 (암호는 Windows 자격 증명 관리자에 보관됨)",
     "このアカウントで接続もする (パスワードは Windows 資格情報マネージャーに保存されます)"},
    {"SSH port", "SSH 포트", "SSH ポート"},
    {"Tunnel port", "터널 포트", "トンネルポート"},
    {"Public address (if different)", "공인 주소 (다를 경우)", "公開アドレス (異なる場合)"},
    {"<a>Show details</a>", "<a>자세히 보기</a>", "<a>詳細を表示</a>"},
    {"<a>Hide details</a>", "<a>자세히 숨기기</a>", "<a>詳細を隠す</a>"},
    {"Next time", "다음부터", "次回から"},
    {"Put a shortcut to this Mac on the desktop", "바탕 화면에 이 Mac 바로 가기 만들기",
     "デスクトップにこの Mac へのショートカットを作成する"},
    {"Connect as soon as scshr opens", "scshr 실행 시 바로 연결", "scshr を開いたらすぐに接続する"},
    {"An administrator account is needed once, to install.", "설치할 때만 관리자 계정이 필요합니다.",
     "インストールのために一度だけ管理者アカウントが必要です。"},
    {"<a>Advanced</a>", "<a>고급</a>", "<a>詳細設定</a>"},
    {"<a>Hide advanced</a>", "<a>고급 숨기기</a>", "<a>詳細設定を隠す</a>"},
    {"Cancel", "취소", "キャンセル"},
    {"Set up and connect", "설정하고 연결", "セットアップして接続"},
    {"This PC cannot look for Macs by itself. Enter the Mac's address instead.",
     "이 PC에서는 Mac을 자동으로 찾을 수 없습니다. 대신 Mac의 주소를 입력하세요.",
     "この PC は Mac を自動で探せません。代わりに Mac のアドレスを入力してください。"},
    {"No Mac with Remote Login turned on answered.\r\nTurn it on in System Settings > General > Sharing, or enter the address.",
     "원격 로그인이 켜진 Mac이 응답하지 않았습니다.\r\n시스템 설정 > 일반 > 공유에서 켜거나 주소를 입력하세요.",
     "リモートログインがオンの Mac から応答がありませんでした。\r\nシステム設定 > 一般 > 共有 でオンにするか、アドレスを入力してください。"},
    {"Setting up {0}", "{0} 설정 중", "{0} をセットアップ中"},
    {"{0} is set up", "{0} 설정 완료", "{0} のセットアップが完了しました"},
    {"Connect now", "지금 연결", "今すぐ接続"},
    {"Don't connect now", "나중에 연결", "あとで接続"},
    {"Continue", "계속", "続行"},
    {"Setup did not finish", "설정을 마치지 못했습니다", "セットアップを完了できませんでした"},
    {"Try again", "다시 시도", "再試行"},
    {"Close", "닫기", "閉じる"},
    {"Choose your Mac in the list, or enter its address.", "목록에서 Mac을 선택하거나 주소를 입력하세요.",
     "一覧から Mac を選ぶか、アドレスを入力してください。"},
    {"Type the name and password of an administrator account on the Mac.",
     "Mac 관리자 계정의 이름과 암호를 입력하세요.", "Mac の管理者アカウントの名前とパスワードを入力してください。"},
    {"\"{0}\" is not a valid Mac address.", "\"{0}\"은(는) 올바른 Mac 주소가 아닙니다.",
     "「{0}」は有効な Mac のアドレスではありません。"},
    {"The SSH port must be a number from 1 to 65535 (22 is the usual one).",
     "SSH 포트는 1에서 65535 사이의 숫자여야 합니다 (보통 22).", "SSH ポートは 1〜65535 の数字にしてください (通常は 22)。"},
    {"The Mac address says port {0} but the SSH port field says {1}. Use one or the other.",
     "Mac 주소에는 포트 {0}, SSH 포트 칸에는 {1}이(가) 적혀 있습니다. 둘 중 하나만 사용하세요.",
     "Mac のアドレスではポート {0}、SSH ポート欄では {1} になっています。どちらか一方だけを使ってください。"},
    {"Connecting to the Mac...", "Mac에 연결하는 중...", "Mac に接続しています..."},
    {"Next, sign in to {0}'s screen.", "이제 {0}의 화면에 로그인하세요.", "次に、{0} の画面にサインインしてください。"},
    {"Opening {0}'s screen as {1} in {2} s...", "{2}초 후 {1}(으)로 {0}의 화면을 엽니다...",
     "{2} 秒後に {1} として {0} の画面を開きます..."},
    {"Choose Connect now when you are ready.", "준비되면 [지금 연결]을 누르세요.",
     "準備ができたら [今すぐ接続] を選んでください。"},
    {"All {0} steps done.", "{0}단계를 모두 마쳤습니다.", "全 {0} ステップが完了しました。"},
    {"Step {0} of {1}: {2}", "{0}/{1}단계: {2}", "ステップ {0}/{1}: {2}"},
    {"Stopping...", "중지하는 중...", "停止しています..."},
    {"The desktop shortcut could not be made: {0}.", "바탕 화면 바로 가기를 만들지 못했습니다: {0}.",
     "デスクトップのショートカットを作成できませんでした: {0}。"},
    {"the desktop folder was not found", "바탕 화면 폴더를 찾을 수 없습니다", "デスクトップフォルダーが見つかりません"},
    {"Windows would not create a shortcut", "Windows에서 바로 가기를 만들지 못했습니다",
     "Windows がショートカットを作成できませんでした"},
    {"the shortcut could not be saved on the desktop", "바로 가기를 바탕 화면에 저장하지 못했습니다",
     "ショートカットをデスクトップに保存できませんでした"},
    {"Open {0} with scshr", "scshr에서 {0} 열기", "scshr で {0} を開く"},
    {"The session could not be started.", "세션을 시작하지 못했습니다.", "セッションを開始できませんでした。"},

    // ── home window (scshr.rc IDD_CONNECT and gui.cpp) ────────────────────────────────────
    {"&Connect", "연결(&C)", "接続(&C)"},
    {"Mac user name", "Mac 사용자 이름", "Mac のユーザー名"},
    {"&Remember password", "암호 저장(&R)", "パスワードを保存(&R)"},
    {"Connect as soon as scshr &opens", "scshr 실행 시 바로 연결(&O)", "scshr を開いたらすぐに接続する(&O)"},
    {"as {0} · <a>Use another account</a>", "{0}(으)로 · <a>다른 계정 사용</a>", "{0} として · <a>別のアカウントを使う</a>"},
    {"Checking the connection...", "연결 확인 중...", "接続を確認しています..."},
    {"Ready", "준비됨", "準備完了"},
    {"Waiting for the Mac", "Mac 대기 중", "Mac を待っています"},
    {"The settings could not be saved: {0}", "설정을 저장하지 못했습니다: {0}", "設定を保存できませんでした: {0}"},
    {"Type the name of the Mac account you want to sign in to.", "로그인할 Mac 계정의 이름을 입력하세요.",
     "サインインする Mac アカウントの名前を入力してください。"},
    {"Type the password for that Mac account.", "그 Mac 계정의 암호를 입력하세요.",
     "その Mac アカウントのパスワードを入力してください。"},
    {"Check the connection", "연결 확인", "接続を確認"},
    {"Options...", "옵션...", "オプション..."},
    {"Remove the desktop shortcut", "바탕 화면 바로 가기 삭제", "デスクトップのショートカットを削除"},
    {"Put a shortcut on the desktop", "바탕 화면에 바로 가기 만들기", "デスクトップにショートカットを作成"},
    {"Set up again...", "다시 설정...", "再セットアップ..."},
    {"Remove this Mac...", "이 Mac 제거...", "この Mac を削除..."},
    {"Remove this Mac", "이 Mac 제거", "この Mac を削除"},
    {"Remove the connection to {0}?\r\n\r\nThis PC will stop being able to reach that Mac until you set it up again.",
     "{0}에 대한 연결을 제거할까요?\r\n\r\n다시 설정할 때까지 이 PC에서 그 Mac에 연결할 수 없게 됩니다.",
     "{0} への接続を削除しますか?\r\n\r\n再びセットアップするまで、この PC からその Mac に接続できなくなります。"},
    {"To clean up the Mac as well, type the password for {0} on {1}. Choose Skip to remove the connection from this PC only.",
     "Mac도 정리하려면 {1}의 {0} 암호를 입력하세요. 이 PC에서만 연결을 제거하려면 [건너뛰기]를 누르세요.",
     "Mac 側も元に戻すには、{1} の {0} のパスワードを入力してください。この PC からだけ接続を削除する場合は [スキップ] を選んでください。"},
    {"Removing...", "제거하는 중...", "削除しています..."},
    {"The connection was removed.", "연결을 제거했습니다.", "接続を削除しました。"},

    // ── options (scshr.rc IDD_OPTIONS and gui.cpp) ────────────────────────────────────────
    {"Options", "옵션", "オプション"},
    {"Play the Mac's sound on this PC", "Mac의 소리를 이 PC에서 재생", "Mac のサウンドをこの PC で再生する"},
    {"Show", "표시할 화면", "表示する画面"},
    {"All monitors, one window each", "모든 모니터 (모니터마다 창 하나)", "すべてのモニタ (モニタごとに 1 ウィンドウ)"},
    {"Everything in one window", "전체를 창 하나에", "すべてを 1 つのウィンドウに"},
    {"Monitor {0}", "모니터 {0}", "モニタ {0}"},
    {"If someone is using the Mac at the same time:", "다른 사람이 동시에 Mac을 사용 중이면:",
     "ほかの人が同時に Mac を使っている場合:"},
    {"Use my own separate session (they keep their screen; I sign in with my account)",
     "내 별도 세션 사용 (상대방은 자기 화면을 계속 쓰고, 나는 내 계정으로 로그인)",
     "自分専用のセッションを使う (相手は自分の画面をそのまま使い、自分は自分のアカウントでサインイン)"},
    {"Share their screen (they must click Allow on the Mac; one mouse and keyboard for both)",
     "상대방의 화면 공유 (상대방이 Mac에서 허용을 눌러야 하며, 마우스와 키보드를 함께 씀)",
     "相手の画面を共有する (相手が Mac で「許可」をクリックする必要があり、マウスとキーボードは共用)"},
    {"A separate session needs macOS 14 or newer and an account that is not already signed in at the Mac; otherwise the screen is shared.",
     "별도 세션에는 macOS 14 이상과, Mac에 아직 로그인되어 있지 않은 계정이 필요합니다. 그렇지 않으면 화면을 공유합니다.",
     "専用のセッションには macOS 14 以降と、Mac にまだサインインしていないアカウントが必要です。条件を満たさない場合は画面を共有します。"},
    {"Language", "언어", "言語"},
    {"Automatic (Windows language)", "자동 (Windows 언어)", "自動 (Windows の言語)"},
    {"OK", "확인", "OK"},

    // ── password prompt (scshr.rc IDD_PASSWORD) ───────────────────────────────────────────
    {"Mac password", "Mac 암호", "Mac のパスワード"},
    {"C&ontinue", "계속(&O)", "続行(&O)"},
    {"S&kip", "건너뛰기(&K)", "スキップ(&K)"},

    // ── session window (scshr.rc IDD_RECONNECT and viewer.cpp) ────────────────────────────
    {"Disconnect", "연결 끊기", "切断"},
    {"Try now", "지금 시도", "今すぐ再試行"},
    {"Reconnecting to {0}", "{0}에 다시 연결하는 중", "{0} に再接続しています"},
    {"The link dropped. scshr keeps this window and tries again by itself.",
     "연결이 끊겼습니다. 이 창에서 자동으로 다시 연결합니다.",
     "接続が切れました。scshr はこのウィンドウを開いたまま、自動で再試行します。"},
    {"Not yet: {0}", "아직 안 됨: {0}", "まだ接続できません: {0}"},
    {"Try {0} of {1}", "시도 {0}/{1}", "試行 {0}/{1}"},
    {"Connecting...", "연결하는 중...", "接続しています..."},
    {"Could not reconnect to {0}", "{0}에 다시 연결하지 못했습니다", "{0} に再接続できませんでした"},
    {"The Mac did not answer.", "Mac이 응답하지 않았습니다.", "Mac が応答しませんでした。"},
    {"The graphics device could not be prepared: {0}", "그래픽 장치를 준비하지 못했습니다: {0}",
     "グラフィックスデバイスを準備できませんでした: {0}"},
    {"No picture arrived from the Mac within 10 seconds.", "10초 안에 Mac에서 화면이 오지 않았습니다.",
     "10 秒以内に Mac から画面が届きませんでした。"},
    {"The connection to {0} was lost.", "{0}와(과)의 연결이 끊겼습니다.", "{0} との接続が切れました。"},
    {"Connected", "연결됨", "接続済み"},
    {"Connection lost", "연결 끊김", "接続が切れました"},
    {"Reconnecting…", "다시 연결하는 중…", "再接続しています…"},
    {"monitor {0}", "모니터 {0}", "モニタ {0}"},
    {"{0} video", "영상 {0}", "映像 {0}"},
    {"{0} audio", "소리 {0}", "音声 {0}"},

    // ── setup steps and results (setup.cpp) ───────────────────────────────────────────────
    {"Connecting to the Mac", "Mac에 연결", "Mac に接続"},
    {"Copying the helper to the Mac", "Mac에 도우미 복사", "Mac にヘルパーをコピー"},
    {"Checking the Mac", "Mac 확인", "Mac を確認"},
    {"Setting up the Mac", "Mac 설정", "Mac をセットアップ"},
    {"Setting up this PC", "이 PC 설정", "この PC をセットアップ"},
    {"Pairing", "페어링", "ペアリング"},
    {"Turning on Screen Sharing", "화면 공유 켜기", "画面共有をオン"},
    {"Testing the connection", "연결 테스트", "接続をテスト"},
    {"The Mac rejected the user name or password", "Mac에서 사용자 이름 또는 암호를 거부했습니다",
     "Mac がユーザー名またはパスワードを拒否しました"},
    {"The Mac's identity has changed", "Mac의 신원이 바뀌었습니다", "Mac の識別情報が変わりました"},
    {"The Mac took too long to answer", "Mac의 응답이 너무 오래 걸렸습니다", "Mac の応答に時間がかかりすぎました"},
    {"This PC cannot reach the Mac", "이 PC에서 Mac에 연결할 수 없습니다", "この PC から Mac に接続できません"},
    {"The Mac did not respond as expected", "Mac이 예상대로 응답하지 않았습니다", "Mac が想定どおりに応答しませんでした"},
    {"The Mac did not report what it is running.", "Mac이 실행 중인 시스템 정보를 알려 주지 않았습니다.",
     "Mac が実行中のシステム情報を返しませんでした。"},
    {"The Mac account must be an administrator (sudo)", "Mac 계정이 관리자(sudo)여야 합니다",
     "Mac のアカウントは管理者 (sudo) である必要があります"},
    {"{0}: the step did not finish cleanly", "{0}: 이 단계가 정상적으로 끝나지 않았습니다",
     "{0}: この手順が正常に終わりませんでした"},
    {"The Mac was returned to how it was.", "Mac을 원래 상태로 되돌렸습니다.", "Mac を元の状態に戻しました。"},
    {"The Mac could not be put back, so it still allows Screen Sharing only through this PC. To undo that, run this on the Mac: sudo /usr/local/libexec/scshr-macos-tunnel.sh uninstall",
     "Mac을 되돌리지 못해, 여전히 이 PC를 통해서만 화면 공유를 허용합니다. 되돌리려면 Mac에서 다음을 실행하세요: sudo /usr/local/libexec/scshr-macos-tunnel.sh uninstall",
     "Mac を元に戻せなかったため、画面共有は引き続きこの PC 経由でのみ許可されています。元に戻すには、Mac で次を実行してください: sudo /usr/local/libexec/scshr-macos-tunnel.sh uninstall"},
    {"Setting up the tunnel needs Administrator rights on this PC.", "터널을 설정하려면 이 PC의 관리자 권한이 필요합니다.",
     "トンネルのセットアップには、この PC の管理者権限が必要です。"},
    {"\"{0}\" is not a valid Mac address. Use a name like \"my-mac.local\", or \"my-mac.local:2222\" for a different SSH port.",
     "\"{0}\"은(는) 올바른 Mac 주소가 아닙니다. \"my-mac.local\"처럼 이름을 쓰거나, SSH 포트가 다르면 \"my-mac.local:2222\"처럼 쓰세요.",
     "「{0}」は有効な Mac のアドレスではありません。「my-mac.local」のような名前か、SSH ポートが異なる場合は「my-mac.local:2222」の形式で入力してください。"},
    {"Enter the name of an administrator account on the Mac.", "Mac 관리자 계정의 이름을 입력하세요.",
     "Mac の管理者アカウントの名前を入力してください。"},
    {"The Mac would not create a temporary folder for the setup files.", "Mac에서 설정 파일용 임시 폴더를 만들지 못했습니다.",
     "Mac でセットアップ用の一時フォルダーを作成できませんでした。"},
    {"The macOS helper files are missing next to scshr.exe (mac\\{0}). Reinstall scshr.",
     "scshr.exe 옆에 macOS 도우미 파일이 없습니다 (mac\\{0}). scshr을(를) 다시 설치하세요.",
     "scshr.exe と同じ場所に macOS ヘルパーファイルがありません (mac\\{0})。scshr を再インストールしてください。"},
    {"Copying {0} ({1} KB)…", "{0} 복사 중 ({1} KB)…", "{0} をコピーしています ({1} KB)…"},
    {"macOS {0} on {1}.", "macOS {0}, {1}.", "macOS {0} ({1})。"},
    {"The tunnel helper for this Mac's processor did not arrive. Try Set up again.",
     "이 Mac의 프로세서용 터널 도우미가 전달되지 않았습니다. 다시 설정해 보세요.",
     "この Mac のプロセッサ用のトンネルヘルパーが届きませんでした。もう一度セットアップしてください。"},
    {"This is an Intel Mac. High Performance mode needs an Apple silicon Mac, so the picture quality will be lower.",
     "Intel Mac입니다. 고성능 모드는 Apple 실리콘 Mac이 필요하므로 화질이 더 낮습니다.",
     "Intel Mac です。高性能モードには Apple シリコン搭載の Mac が必要なため、画質は低くなります。"},
    {"This Mac runs macOS {0}. High Performance screen sharing needs macOS 14 or newer.",
     "이 Mac은 macOS {0}을(를) 실행 중입니다. 고성능 화면 공유에는 macOS 14 이상이 필요합니다.",
     "この Mac は macOS {0} です。高性能の画面共有には macOS 14 以降が必要です。"},
    {"The Mac's firewall is on; scshr registered its helper with it. If the connection test fails, check System Settings > Network > Firewall.",
     "Mac의 방화벽이 켜져 있어 scshr 도우미를 방화벽에 등록했습니다. 연결 테스트가 실패하면 시스템 설정 > 네트워크 > 방화벽을 확인하세요.",
     "Mac のファイアウォールがオンのため、scshr はヘルパーをファイアウォールに登録しました。接続テストに失敗する場合は、システム設定 > ネットワーク > ファイアウォール を確認してください。"},
    {"The Mac could not set up its side of the tunnel", "Mac 쪽 터널을 설정하지 못했습니다",
     "Mac 側のトンネルをセットアップできませんでした"},
    {"The Mac did not return a pairing code. {0}", "Mac이 페어링 코드를 돌려주지 않았습니다. {0}",
     "Mac からペアリングコードが返されませんでした。{0}"},
    {"The Mac produced its pairing code.", "Mac이 페어링 코드를 만들었습니다.", "Mac がペアリングコードを作成しました。"},
    {"The Mac would not accept this PC as a peer", "Mac이 이 PC를 피어로 받아들이지 않았습니다",
     "Mac がこの PC をピアとして受け入れませんでした"},
    {"Waking the tunnel…", "터널을 깨우는 중…", "トンネルを起動しています…"},
    {"The Mac answered on the tunnel address.", "Mac이 터널 주소에서 응답했습니다.", "Mac がトンネルのアドレスで応答しました。"},
    {"This PC cannot reach the Mac's tunnel port", "이 PC에서 Mac의 터널 포트에 연결할 수 없습니다",
     "この PC から Mac のトンネルポートに接続できません"},
    {"UDP port {0} must reach the Mac. If the Mac is behind a home router, forward UDP port {0} to the Mac and run Set up again.",
     "UDP 포트 {0}이(가) Mac까지 닿아야 합니다. Mac이 공유기 뒤에 있다면 UDP 포트 {0}을(를) Mac으로 포워딩한 뒤 다시 설정하세요.",
     "UDP ポート {0} が Mac に届く必要があります。Mac がルーターの内側にある場合は、UDP ポート {0} を Mac に転送してから、もう一度セットアップしてください。"},
    {"Screen Sharing is still off on the Mac. Turn on \"Screen Sharing\" in System Settings > General > Sharing.",
     "Mac에서 화면 공유가 아직 꺼져 있습니다. 시스템 설정 > 일반 > 공유에서 '화면 공유'를 켜세요.",
     "Mac の画面共有がまだオフです。システム設定 > 一般 > 共有 で「画面共有」をオンにしてください。"},
    {"The tunnel is working but Screen Sharing did not answer", "터널은 작동하지만 화면 공유가 응답하지 않았습니다",
     "トンネルは動作していますが、画面共有が応答しませんでした"},
    {"The Mac is reachable, but nothing answered on the screen sharing port. Turn on \"Screen Sharing\" in System Settings > General > Sharing on the Mac, then use Check connection.",
     "Mac에는 연결되지만 화면 공유 포트에서 응답이 없습니다. Mac의 시스템 설정 > 일반 > 공유에서 '화면 공유'를 켠 다음 [연결 확인]을 사용하세요.",
     "Mac には接続できますが、画面共有のポートが応答しません。Mac のシステム設定 > 一般 > 共有 で「画面共有」をオンにしてから、[接続を確認] を使ってください。"},
    {"Your Mac is ready to use", "Mac을 사용할 준비가 되었습니다", "Mac を使う準備ができました"},
    {"The tunnel is up and the Mac answered on the screen sharing port ({0}). You can start a session now.",
     "터널이 연결되었고 Mac이 화면 공유 포트에서 응답했습니다 ({0}). 이제 세션을 시작할 수 있습니다.",
     "トンネルが接続され、Mac が画面共有のポートで応答しました ({0})。セッションを開始できます。"},
    {"Setup was stopped", "설정을 중지했습니다", "セットアップを中止しました"},
    {"Nothing further was changed on the Mac.", "Mac에서는 더 이상 아무것도 바뀌지 않았습니다.",
     "Mac ではそれ以上何も変更されていません。"},

    // ── connection status (setup.cpp check_link) ──────────────────────────────────────────
    {"This PC has not been set up yet. Run Set up to connect it to your Mac.",
     "이 PC는 아직 설정되지 않았습니다. 설정을 실행해 Mac과 연결하세요.",
     "この PC はまだセットアップされていません。セットアップを実行して Mac と接続してください。"},
    {"The tunnel is installed but the Mac details were not saved. Run Set up again.",
     "터널은 설치되어 있지만 Mac 정보가 저장되지 않았습니다. 다시 설정하세요.",
     "トンネルはインストールされていますが、Mac の情報が保存されていません。もう一度セットアップしてください。"},
    {"The scshr tunnel service is not running on this PC. Run Set up again to repair it.",
     "이 PC에서 scshr 터널 서비스가 실행되고 있지 않습니다. 다시 설정해 복구하세요.",
     "この PC で scshr のトンネルサービスが動いていません。もう一度セットアップして修復してください。"},
    {"The tunnel is up but the Mac is not answering Screen Sharing. Turn on \"Screen Sharing\" in System Settings > General > Sharing on the Mac.",
     "터널은 연결되었지만 Mac이 화면 공유에 응답하지 않습니다. Mac의 시스템 설정 > 일반 > 공유에서 '화면 공유'를 켜세요.",
     "トンネルは接続されていますが、Mac が画面共有に応答していません。Mac のシステム設定 > 一般 > 共有 で「画面共有」をオンにしてください。"},
    {"This PC cannot reach the Mac's tunnel port. UDP port {0} must reach the Mac. If the Mac is behind a home router, forward UDP port {0} to the Mac and run Set up again.",
     "이 PC에서 Mac의 터널 포트에 연결할 수 없습니다. UDP 포트 {0}이(가) Mac까지 닿아야 합니다. Mac이 공유기 뒤에 있다면 UDP 포트 {0}을(를) Mac으로 포워딩한 뒤 다시 설정하세요.",
     "この PC から Mac のトンネルポートに接続できません。UDP ポート {0} が Mac に届く必要があります。Mac がルーターの内側にある場合は、UDP ポート {0} を Mac に転送してから、もう一度セットアップしてください。"},

    // ── removing the pairing (setup.cpp run_unpair) ───────────────────────────────────────
    {"the Mac address is not valid", "Mac 주소가 올바르지 않습니다", "Mac のアドレスが正しくありません"},
    {"the Mac would not create a temporary folder", "Mac에서 임시 폴더를 만들지 못했습니다",
     "Mac で一時フォルダーを作成できませんでした"},
    {"the macOS helper script is missing next to scshr.exe", "scshr.exe 옆에 macOS 도우미 스크립트가 없습니다",
     "scshr.exe と同じ場所に macOS ヘルパースクリプトがありません"},
    {"The Mac was reset: {0}", "Mac을 원래대로 되돌렸습니다: {0}", "Mac を元に戻しました: {0}"},
    {"The Mac could not be reset: {0}", "Mac을 원래대로 되돌리지 못했습니다: {0}", "Mac を元に戻せませんでした: {0}"},
    {"This PC had nothing to remove.", "이 PC에는 제거할 것이 없었습니다.", "この PC には削除するものがありませんでした。"},
    {"Removed {0} from this PC.", "이 PC에서 {0}을(를) 제거했습니다.", "この PC から {0} を削除しました。"},
    {"This PC could not be fully cleaned up: {0}", "이 PC를 완전히 정리하지 못했습니다: {0}",
     "この PC を完全にはクリーンアップできませんでした: {0}"},
    {"The saved Mac details and password were removed from this PC.", "저장된 Mac 정보와 암호를 이 PC에서 삭제했습니다.",
     "保存されていた Mac の情報とパスワードをこの PC から削除しました。"},

    // ── SSH (ssh_client.cpp) ──────────────────────────────────────────────────────────────
    {"Windows networking or the SSH library could not be started", "Windows 네트워킹 또는 SSH 라이브러리를 시작하지 못했습니다",
     "Windows のネットワーク機能または SSH ライブラリを開始できませんでした"},
    {"The name \"{0}\" could not be found on the network", "네트워크에서 \"{0}\" 이름을 찾을 수 없습니다",
     "ネットワーク上で「{0}」という名前が見つかりません"},
    {"the Mac did not answer", "Mac이 응답하지 않았습니다", "Mac が応答しませんでした"},
    {"the connection was refused", "연결이 거부되었습니다", "接続が拒否されました"},
    {"the Mac did not answer within {0} seconds", "Mac이 {0}초 안에 응답하지 않았습니다", "Mac が {0} 秒以内に応答しませんでした"},
    {"Cannot reach {0} on port {1}: {2}. Check that the Mac is on and that Remote Login is turned on in System Settings > General > Sharing.",
     "{0}의 포트 {1}에 연결할 수 없습니다: {2}. Mac이 켜져 있는지, 시스템 설정 > 일반 > 공유에서 원격 로그인이 켜져 있는지 확인하세요.",
     "{0} のポート {1} に接続できません: {2}。Mac の電源が入っていること、システム設定 > 一般 > 共有 でリモートログインがオンになっていることを確認してください。"},
    {"Connecting to {0} on port {1}…", "{0}의 포트 {1}에 연결하는 중…", "{0} のポート {1} に接続しています…"},
    {"The SSH library could not be started", "SSH 라이브러리를 시작하지 못했습니다", "SSH ライブラリを開始できませんでした"},
    {"The Mac did not complete an SSH handshake: {0}", "Mac이 SSH 핸드셰이크를 끝내지 않았습니다: {0}",
     "Mac が SSH ハンドシェイクを完了しませんでした: {0}"},
    {"The Mac did not present an SSH host key", "Mac이 SSH 호스트 키를 보내지 않았습니다", "Mac が SSH ホストキーを提示しませんでした"},
    {"The Mac's identity has changed since it was set up. This can mean the Mac was reinstalled, or that something else is answering at this address. Set up again only if you know why it changed.",
     "설정한 뒤로 Mac의 신원이 바뀌었습니다. Mac을 다시 설치했거나, 이 주소에서 다른 기기가 응답하고 있을 수 있습니다. 바뀐 이유를 알 때만 다시 설정하세요.",
     "セットアップ後に Mac の識別情報が変わりました。Mac を再インストールしたか、このアドレスで別の機器が応答している可能性があります。変わった理由がわかっている場合にのみ、もう一度セットアップしてください。"},
    {"Identity of the Mac: SHA256:{0}", "Mac의 신원: SHA256:{0}", "Mac の識別情報: SHA256:{0}"},
    {"The Mac accepted the connection without a password.", "Mac이 암호 없이 연결을 받아들였습니다.",
     "Mac がパスワードなしで接続を受け入れました。"},
    {"The Mac rejected the user name or password. Use the name and password of an administrator account on the Mac.",
     "Mac에서 사용자 이름 또는 암호를 거부했습니다. Mac 관리자 계정의 이름과 암호를 사용하세요.",
     "Mac がユーザー名またはパスワードを拒否しました。Mac の管理者アカウントの名前とパスワードを使ってください。"},
    {"Signed in as {0}.", "{0}(으)로 로그인했습니다.", "{0} としてサインインしました。"},
    {"The connection to the Mac was closed", "Mac과의 연결이 닫혔습니다", "Mac との接続が閉じられました"},
    {"The Mac did not finish the step within {0} seconds", "Mac이 {0}초 안에 단계를 끝내지 않았습니다",
     "Mac が {0} 秒以内に手順を完了しませんでした"},
    {"The Mac refused to open a command channel: {0}", "Mac이 명령 채널 열기를 거부했습니다: {0}",
     "Mac がコマンドチャネルを開くのを拒否しました: {0}"},
    {"The Mac refused to run the command: {0}", "Mac이 명령 실행을 거부했습니다: {0}", "Mac がコマンドの実行を拒否しました: {0}"},
    {"Sending data to the Mac failed: {0}", "Mac에 데이터를 보내지 못했습니다: {0}", "Mac へのデータ送信に失敗しました: {0}"},
    {"Copying {0} to the Mac failed: {1}", "Mac에 {0}을(를) 복사하지 못했습니다: {1}", "Mac への {0} のコピーに失敗しました: {1}"},
    {"Could not copy a file to the Mac ({0}): {1}", "Mac에 파일을 복사하지 못했습니다 ({0}): {1}",
     "Mac にファイルをコピーできませんでした ({0}): {1}"},
};

const std::unordered_map<std::string_view, const Translation*>& catalog_index() {
    static const auto index = [] {
        std::unordered_map<std::string_view, const Translation*> m;
        for (const Translation& t : kCatalog) m.emplace(t.en, &t);
        return m;
    }();
    return index;
}

Lang lang_of_tag(std::wstring_view tag) {   // "ko-KR", "ja", "en-US", ...
    const std::wstring_view primary = tag.substr(0, tag.find(L'-'));
    if (primary == L"ko") return Lang::Ko;
    if (primary == L"ja") return Lang::Ja;
    return Lang::En;
}

bool speaks(std::wstring_view tag) {
    const std::wstring_view primary = tag.substr(0, tag.find(L'-'));
    return primary == L"en" || primary == L"ko" || primary == L"ja";
}

}  // namespace

Lang windows_language() {
    // The ordered list from Settings > Time & language > Language & region (display language first).
    ULONG count = 0, chars = 0;
    if (GetUserPreferredUILanguages(MUI_LANGUAGE_NAME, &count, nullptr, &chars) && chars > 0) {
        std::vector<WCHAR> buf(chars);
        if (GetUserPreferredUILanguages(MUI_LANGUAGE_NAME, &count, buf.data(), &chars)) {
            for (const WCHAR* p = buf.data(); *p; p += wcslen(p) + 1)
                if (speaks(p)) return lang_of_tag(p);
        }
    }
    return Lang::En;
}

Lang resolve_language(const std::string& setting) {
    if (setting == "en") return Lang::En;
    if (setting == "ko") return Lang::Ko;
    if (setting == "ja") return Lang::Ja;
    return windows_language();
}

void set_language(Lang lang) { g_lang.store(lang); }
Lang language() { return g_lang.load(); }

const char* tr(const char* en) {
    const Lang lang = language();
    if (lang == Lang::En || !en) return en;
    const auto& index = catalog_index();
    const auto it = index.find(en);
    if (it == index.end()) return en;
    return lang == Lang::Ko ? it->second->ko : it->second->ja;
}

std::string format_placeholders(std::string_view pattern, std::initializer_list<std::string_view> args) {
    std::string out;
    out.reserve(pattern.size() + 32);
    for (size_t i = 0; i < pattern.size(); ++i) {
        if (pattern[i] == '{' && i + 2 < pattern.size() && pattern[i + 1] >= '0' && pattern[i + 1] <= '9' &&
            pattern[i + 2] == '}') {
            const size_t n = size_t(pattern[i + 1] - '0');
            if (n < args.size()) {
                out += *(args.begin() + n);
                i += 2;
                continue;
            }
        }
        out += pattern[i];
    }
    return out;
}

std::string trf(const char* en, std::initializer_list<std::string_view> args) {
    return format_placeholders(tr(en), args);
}

void localize_dialog_font(HWND dlg) {
    const Lang lang = language();
    if (lang == Lang::En) return;
    // Same size as the templates' FONT 9, at the window's DPI. Fonts are kept for the life of the process:
    // there is one per language and DPI in use, and dialogs come and go.
    struct Key { Lang lang; LONG height; HFONT font; };
    static std::mutex mu;
    static std::vector<Key> fonts;
    const LONG height = -MulDiv(9, int(GetDpiForWindow(dlg)), 72);
    HFONT font = nullptr;
    {
        std::lock_guard<std::mutex> lock(mu);
        for (const Key& k : fonts)
            if (k.lang == lang && k.height == height) font = k.font;
        if (!font) {
            LOGFONTA lf{};
            lf.lfHeight = height;
            lf.lfWeight = FW_NORMAL;
            lf.lfCharSet = DEFAULT_CHARSET;
            lf.lfQuality = CLEARTYPE_QUALITY;
            std::strcpy(lf.lfFaceName, lang == Lang::Ko ? "Malgun Gothic" : "Yu Gothic UI");
            font = CreateFontIndirectA(&lf);
            if (!font) return;
            fonts.push_back({lang, height, font});
        }
    }
    // The dialog's own font first: gui.cpp derives its heading fonts from WM_GETFONT on the dialog.
    SendMessageA(dlg, WM_SETFONT, WPARAM(font), FALSE);
    EnumChildWindows(dlg, [](HWND child, LPARAM lp) -> BOOL {
        SendMessageA(child, WM_SETFONT, WPARAM(lp), TRUE);
        return TRUE;
    }, LPARAM(font));
}

void localize_dialog(HWND dlg) {
    if (language() == Lang::En) return;
    localize_dialog_font(dlg);
    const auto translate = [](HWND h) {
        const int n = GetWindowTextLengthA(h);
        if (n <= 0) return;
        std::string text(size_t(n) + 1, '\0');
        text.resize(size_t(GetWindowTextA(h, text.data(), n + 1)));
        const char* t = tr(text.c_str());
        if (t != text.c_str()) SetWindowTextA(h, t);
    };
    translate(dlg);
    EnumChildWindows(dlg, [](HWND child, LPARAM lp) -> BOOL {
        (*reinterpret_cast<decltype(translate)*>(lp))(child);
        return TRUE;
    }, LPARAM(&translate));
}

std::span<const Translation> translations() { return kCatalog; }

}  // namespace scshr::app
