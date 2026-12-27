# G6 loop 实测：common.php:1773

## 选择的链

- chain id：`chn_c3592ce12efa4873`
- title：`command_exec @ common.php:1773 ← fileName（来自 $_POST[firwareFileName]）`
- 来源：G4 得分 40、G5 已过审计的候选链
- 选它是因为它是上一轮 G6 的真实 `unknown` 样本：缺 `$_POST` → `doFirmwareUpgradeTFTP` 的传参代码，以及 `sessionEnabled()` 门控。

## 测试前

```text
verdict = unknown
confidence = medium
evidenceVerified = true
summary: 缺 $_POST[firwareFileName]→doAction 传参代码，且 index.php 受 sessionEnabled() 门控
```

## 实测结果

使用 `python -m app.ida_verify --eid eng_3e4514de6de17043 --all --ids chn_c3592ce12efa4873`，
当前 `settings.json` 的 `g6.loop.enabled = true`。

```text
verdict = triggerable
confidence = medium
evidenceVerified = true
chainVerified = true
state = done / done = true / stopReason = done
loop: round=3, maxRounds=3, probesUsed=5, maxProbes=10,
      elapsedMs=24811, idaFuncUsed=0, active=false
```

## 探针轨迹

| 轮次 | 探针 | 参数 | 结果 |
|---|---|---|---|
| 1 | read_file | common.php:1440-1520 | 找到 1486-1487 的 `$_POST[firwareFileName]` → `doFirmwareUpgradeTFTP(...)` |
| 1 | grep | `firwareFileName|doFirmwareUpgradeTFTP|TFTPServer`，scope `root-2.0.3/home/www` | 命中 6 条，含 1486/1487/1772/1773 与模板 maxlength |
| 1 | grep | `function sessionEnabled|function checkSession|checkSession\(` | 命中 11 条，定位 checkSession/sessionEnabled |
| 2 | read_file | common.php:225-260 | 读 sessionEnabled 实现 |
| 2 | read_file | common.php:70-145 | 读构造函数与 checkSession 入口 |
| 3 | — | — | 模型给最终判定，loop 结束 |

## 最终 chain

1. `http-entry`：lighttpd docroot `/home/www/`、`.php => /usr/local/bin/php`、`require_once 'common.php'`
2. `caller-chain`：index.php:11 `$GUIobject->doAction()`，common.php doAction/checkAction
3. `input-source`：`else if($_POST['firwareFileName'] != '')` 与
   `$this->doFirmwareUpgradeTFTP($_POST['firwareFileName'], $_POST['tftpServerIP']);`
4. `sink`：`exec("tftp -g -l /tmp/firmware.tar -r ". $fileName ." ". $TFTPServer,$dummy, $res);`
5. `bounds`：服务端无 escapeshellarg/白名单/长度检查；仅模板侧有 `maxlength=64` 客户端约束

## 仍保留的 gaps（medium 置信的原因）

- `checkSession()` 函数体（common.php:136 起）未读全，无法判定是否强制登录会话（影响未授权可达性/评级）
- `$this->navigation[1]=='Maintenance'` 的来源未采到（page/menu 如何映射），无法给出确切触发请求形态

## 注意

- 这次是 CLI 单链测试，只更新了 `runs/<eid>/ida/trace-llm.json`，没有走 engine `_g6_promote` 更新 DB 的 chain status / score。
- 该链是源码链，没有触发 `ida_func`；二进制链（例如 `popen ← zif_shell_exec`）需要在补 `mod_cgi.so` facts 后再测。
- 测试前备份：`trace-llm.before-g6loop-test.json`、`oracle.before-g6loop-test.db`。
