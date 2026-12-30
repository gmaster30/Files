<?php
session_start();
const DIR = __DIR__ . '/pastes';
const MAX_BYTES = 524288; // 512 KB
const GUARD = "<?php exit; ?>\n"; // stops pastes being read directly through Apache
const EXPIRY = ['never'=>0, '10 minutes'=>600, '1 hour'=>3600, '1 day'=>86400, '1 week'=>604800, '30 days'=>2592000];
const TYPES = ['Plain text'=>'txt','PHP'=>'php','HTML'=>'html','CSS'=>'css','JavaScript'=>'js','Python'=>'py','SQL'=>'sql','JSON'=>'json','Java'=>'java','C++'=>'cpp','Bash'=>'sh'];

if (!is_dir(DIR)) mkdir(DIR, 0755, true);
if (empty($_SESSION['token'])) $_SESSION['token'] = bin2hex(random_bytes(16));

function h($s) { return htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
function field($k) { return isset($_POST[$k]) && is_string($_POST[$k]) ? $_POST[$k] : ''; }
function path($id) { return DIR . "/$id.php"; }
function load($id) {
    if (!preg_match('/^[a-f0-9]{10}$/', $id) || !is_file(path($id))) return null;
    $p = json_decode(substr((string)@file_get_contents(path($id)), strlen(GUARD)), true);
    if (!$p) return null;
    if ($p['expires'] && $p['expires'] < time()) { @unlink(path($id)); return null; }
    return $p;
}

$error = '';
$paste = null;
$show = false;
$id = isset($_GET['id']) && is_string($_GET['id']) ? $_GET['id'] : '';
$post = $_SERVER['REQUEST_METHOD'] === 'POST';
if ($post && !hash_equals($_SESSION['token'], field('token'))) { $error = 'Your session expired, or the paste was too large. Reload and try again.'; $post = false; }

// Create
if ($post && $id === '') {
    $text = field('content');
    if (trim($text) === '') $error = 'Type or paste some text first.';
    elseif (strlen($text) > MAX_BYTES) $error = 'That paste is over 512 KB. Split it into smaller pastes.';
    else {
        $new = bin2hex(random_bytes(5));
        $secs = EXPIRY[field('expiry')] ?? 0;
        $data = [
            'title' => trim(field('title')) ?: 'Untitled',
            'content' => $text,
            'type' => isset(TYPES[field('type')]) ? field('type') : 'Plain text',
            'created' => time(),
            'expires' => $secs ? time() + $secs : 0,
            'public' => field('visibility') === 'public',
            'burn' => field('burn') === '1',
            'hash' => field('password') !== '' ? password_hash(field('password'), PASSWORD_DEFAULT) : '',
        ];
        $json = json_encode($data, JSON_INVALID_UTF8_SUBSTITUTE);
        if (file_put_contents(path($new), GUARD . $json, LOCK_EX) === false) $error = 'Could not save. Check that the pastes folder is writable.';
        else { header("Location: ?id=$new&new=1"); exit; }
    }
}

// View
if ($id !== '') {
    $paste = load($id);
    if (!$paste) http_response_code(404);
    else {
        $locked = $paste['hash'] !== '' || $paste['burn'];
        if (!$locked) $show = true;
        elseif ($post) {
            if ($paste['hash'] !== '' && !password_verify(field('password'), $paste['hash'])) $error = 'Wrong password.';
            elseif ($paste['burn']) {
                // rename first so only one visitor can ever claim it
                $tmp = path($id) . '.burn.php';
                if (@rename(path($id), $tmp)) { unlink($tmp); $show = true; } else $paste = null;
            } else $show = true;
        }
        if ($show && !$locked && isset($_GET['raw'])) {
            header('Content-Type: text/plain; charset=utf-8');
            header('X-Content-Type-Options: nosniff');
            if (isset($_GET['dl'])) header("Content-Disposition: attachment; filename=\"$id." . TYPES[$paste['type']] . '"');
            echo $paste['content']; exit;
        }
    }
}

// Recent public pastes
$recent = [];
if ($id === '') {
    foreach (glob(DIR . '/*.php') as $f) {
        $k = basename($f, '.php');
        $p = load($k);
        if ($p && $p['public'] && !$p['burn'] && $p['hash'] === '') $recent[$k] = $p;
    }
    uasort($recent, function ($a, $b) { return $b['created'] - $a['created']; });
    $recent = array_slice($recent, 0, 10, true);
}
$clone = isset($_GET['clone']) && is_string($_GET['clone']) ? load($_GET['clone']) : null;
if ($clone && ($clone['hash'] !== '' || $clone['burn'])) $clone = null;
$draft = $post ? field('content') : ($clone['content'] ?? '');
header('Cache-Control: no-store');
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?= $show ? h($paste['title']) . ' - ' : '' ?>Local Paste</title>
<style>
:root{color-scheme:light dark;--bg:#e9eef2;--sheet:#fff;--ink:#14263d;--mute:#56687d;--line:#c3cfda;--mark:#ffe14d}
@media(prefers-color-scheme:dark){:root{--bg:#101a26;--sheet:#182536;--ink:#e4edf6;--mute:#9db0c4;--line:#33465c}}
*{box-sizing:border-box}
body{margin:0 auto;max-width:860px;padding:20px;background:var(--bg);color:var(--ink);font:16px/1.5 "Trebuchet MS",Verdana,sans-serif}
a{color:inherit}
header a{font-size:1.7rem;font-weight:bold;text-decoration:none;background:linear-gradient(transparent 55%,var(--mark) 55%)}
input,select,textarea,button{font:inherit;color:inherit;background:var(--sheet);border:1px solid var(--line);border-radius:4px;padding:8px}
textarea,pre{width:100%;font:14px/1.6 Consolas,monospace}
textarea{min-height:320px;resize:vertical;tab-size:4}
.row{display:flex;flex-wrap:wrap;gap:12px;align-items:end;margin:12px 0}
label{display:grid;gap:4px;font-size:.9rem;color:var(--mute)}
.grow{flex:1;min-width:200px}
button,.btn{background:var(--mark);color:#14263d;border:0;border-radius:4px;padding:8px 16px;font-weight:bold;cursor:pointer;text-decoration:none}
pre{background:var(--sheet);border:1px solid var(--line);padding:12px 0;overflow:auto;counter-reset:n}
pre span{display:block;padding-right:12px;min-height:1.6em}
pre span::before{counter-increment:n;content:counter(n);display:inline-block;width:4em;padding-right:1em;text-align:right;color:var(--mute);user-select:none}
.error{border-left:6px solid #d33;padding:8px 12px;background:var(--sheet)}
li{margin:6px 0}small{color:var(--mute)}
</style>
</head>
<body>
<header><a href="./">Local Paste</a></header>
<?php if ($error): ?><p class="error" role="alert"><?= h($error) ?></p><?php endif ?>

<?php if ($id === ''): ?>
<form method="post" action="./">
  <input type="hidden" name="token" value="<?= h($_SESSION['token']) ?>">
  <p><textarea name="content" aria-label="Paste text" placeholder="Paste your text or code here" required><?= "\n" . h($draft) ?></textarea></p>
  <div class="row">
    <label class="grow">Title <input name="title" maxlength="100" value="<?= h($post ? field('title') : ($clone['title'] ?? '')) ?>"></label>
    <label>Type <select name="type"><?php foreach (TYPES as $t => $x): ?><option<?= ($clone['type'] ?? '') === $t ? ' selected' : '' ?>><?= h($t) ?></option><?php endforeach ?></select></label>
    <label>Expires <select name="expiry"><?php foreach (EXPIRY as $e => $x): ?><option><?= $e ?></option><?php endforeach ?></select></label>
    <label>Visibility <select name="visibility"><option value="unlisted">Unlisted</option><option value="public">Public</option></select></label>
  </div>
  <div class="row">
    <label>Password (optional) <input type="password" name="password" autocomplete="new-password"></label>
    <span><input type="checkbox" name="burn" value="1" id="burn"> <label for="burn" style="display:inline">Delete after one view</label></span>
    <button>Create paste</button>
  </div>
</form>
<h2>Recent public pastes</h2>
<?php if (!$recent): ?><p>Nothing here yet. Create a public paste and it will show up.</p><?php endif ?>
<ul><?php foreach ($recent as $k => $p): ?><li><a href="?id=<?= $k ?>"><?= h($p['title']) ?></a> <small><?= h($p['type']) ?>, <?= date('Y-m-d H:i', $p['created']) ?> UTC<?= date_default_timezone_get() === 'UTC' ? '' : ' offset ' . date('P') ?></small></li><?php endforeach ?></ul>

<?php elseif (!$paste): ?>
<p>This paste doesn't exist. It may have expired or already been viewed. <a href="./">Create a new one</a>.</p>

<?php elseif (!$show): ?>
<?php if (isset($_GET['new'])): ?><p>Paste created. Share this link: <input class="grow" readonly value="" id="link" size="50"></p><?php endif ?>
<form method="post" action="?id=<?= h($id) ?>" class="row">
  <input type="hidden" name="token" value="<?= h($_SESSION['token']) ?>">
  <?php if ($paste['hash'] !== ''): ?><label>Password <input type="password" name="password" required></label><?php endif ?>
  <?php if ($paste['burn']): ?><p>This paste is deleted as soon as you open it.</p><?php endif ?>
  <button>Show paste</button>
</form>

<?php else: ?>
<h1><?= h($paste['title']) ?></h1>
<p><small><?= h($paste['type']) ?><?= $paste['burn'] ? '. Now deleted, so copy it before leaving.' : ($paste['expires'] ? '. Expires ' . date('Y-m-d H:i P', $paste['expires']) : '. Never expires.') ?></small></p>
<div class="row">
  <button type="button" id="copy">Copy text</button>
  <?php if (!$locked): ?>
  <a class="btn" href="?id=<?= h($id) ?>&raw=1">View raw</a>
  <a class="btn" href="?id=<?= h($id) ?>&raw=1&dl=1">Download</a>
  <a class="btn" href="?clone=<?= h($id) ?>">Clone</a>
  <?php endif ?>
</div>
<pre><?php foreach (preg_split('/\r\n|\r|\n/', $paste['content']) as $line) echo '<span>' . h($line) . '</span>'; ?></pre>
<textarea id="source" hidden><?= "\n" . h($paste['content']) ?></textarea>
<?php endif ?>

<script>
var link = document.getElementById('link');
if (link) { link.value = location.href.replace('&new=1', ''); link.onfocus = function () { link.select(); }; }
var copy = document.getElementById('copy');
if (copy) copy.onclick = function () {
  var s = document.getElementById('source');
  function fallback() { s.hidden = false; s.select(); var ok = document.execCommand('copy'); s.hidden = true; copy.textContent = ok ? 'Copied' : 'Copy failed'; }
  if (navigator.clipboard) navigator.clipboard.writeText(s.value).then(function () { copy.textContent = 'Copied'; }, fallback);
  else fallback();
};
</script>
</body>
</html>
