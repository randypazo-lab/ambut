<?php
/**
 * Login, register, forgot/reset password for the Room Scheduling System.
 * Successful login sends users to index.php (main app).
 * Database: see database/install.sql — table `users`.
 */
session_start();

require_once __DIR__ . "/config/db.php";

$page = $_GET["page"] ?? "login";
$error = "";
$success = "";

// Logged-in users go straight to the scheduling app
if (!empty($_SESSION["user_id"]) && in_array($page, ["login", "register", "dashboard"], true)) {
    header("Location: index.php");
    exit;
}

if ($page === "logout") {
    session_destroy();
    header("Location: auth.php?page=login");
    exit;
}

if ($page === "register" && isset($_POST["register"])) {
    $username = trim($_POST["username"] ?? "");
    $password = $_POST["password"] ?? "";

    if ($username !== "" && $password !== "") {
        $check = $pdo->prepare("SELECT id FROM users WHERE username = ?");
        $check->execute([$username]);

        if ($check->fetch()) {
            $error = "Username already exists.";
        } else {
            $hash = password_hash($password, PASSWORD_DEFAULT);
            $stmt = $pdo->prepare("INSERT INTO users (username, password) VALUES (?, ?)");
            $stmt->execute([$username, $hash]);
            $success = "Account created! Log in to continue.";
            $page = "login";
        }
    } else {
        $error = "Please fill in all fields.";
    }
}

if ($page === "login" && isset($_POST["login"])) {
    $username = trim($_POST["username"] ?? "");
    $password = $_POST["password"] ?? "";

    $stmt = $pdo->prepare("SELECT * FROM users WHERE username = ? LIMIT 1");
    $stmt->execute([$username]);
    $user = $stmt->fetch();

    if ($user && password_verify($password, $user["password"])) {
        session_regenerate_id(true);
        $_SESSION["user_id"] = (int) $user["id"];
        $_SESSION["username"] = $user["username"];
        header("Location: index.php");
        exit;
    }
    $error = "Invalid username or password.";
}

if ($page === "forgot" && isset($_POST["forgot"])) {
    $username = trim($_POST["username"] ?? "");
    $token = bin2hex(random_bytes(16));
    $stmt = $pdo->prepare("UPDATE users SET reset_token = ? WHERE username = ?");
    $stmt->execute([$token, $username]);
    if ($stmt->rowCount() > 0) {
        $success = "Reset link: auth.php?page=reset&token=" . htmlspecialchars($token);
    } else {
        $error = "Username not found.";
    }
}

if ($page === "reset" && isset($_POST["reset"])) {
    $token = $_GET["token"] ?? "";
    $newPass = $_POST["password"] ?? "";
    if ($token !== "" && $newPass !== "") {
        $hash = password_hash($newPass, PASSWORD_DEFAULT);
        $stmt = $pdo->prepare("UPDATE users SET password = ?, reset_token = NULL WHERE reset_token = ?");
        $stmt->execute([$hash, $token]);
        $success = "Password updated. You can log in now.";
        $page = "login";
    } else {
        $error = "Invalid request.";
    }
}

if ($page === "dashboard") {
    header("Location: index.php");
    exit;
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Room Schedule — Sign in</title>
    <link rel="stylesheet" href="assets/css/auth.css">
</head>
<body class="auth-body">
    <div class="auth-shell">
        <div class="auth-card card-pop">
            <div class="auth-mascot" aria-hidden="true">📚</div>
            <h1 class="auth-title">Room Scheduler</h1>
            <p class="auth-sub">ITE 16 — book rooms, skip conflicts, stay on time.</p>

            <?php if ($error): ?>
                <div class="alert alert-err" role="alert"><?php echo htmlspecialchars($error); ?></div>
            <?php endif; ?>
            <?php if ($success): ?>
                <div class="alert alert-ok" role="alert"><?php echo $success; ?></div>
            <?php endif; ?>

            <?php if ($page === "register"): ?>
                <form method="POST" class="auth-form">
                    <label class="lbl">Username</label>
                    <input name="username" class="inp" placeholder="pick a fun name" autocomplete="username" required>

                    <label class="lbl">Password</label>
                    <input type="password" name="password" class="inp" placeholder="••••••••" autocomplete="new-password" required>

                    <button type="submit" name="register" class="btn btn-primary btn-fat">Create account</button>
                </form>
                <p class="auth-switch">Already have an account? <a href="auth.php?page=login">Sign in</a></p>

            <?php elseif ($page === "forgot"): ?>
                <form method="POST" class="auth-form">
                    <label class="lbl">Username</label>
                    <input name="username" class="inp" required>
                    <button type="submit" name="forgot" class="btn btn-warn btn-fat">Get reset link</button>
                </form>
                <p class="auth-switch"><a href="auth.php?page=login">Back to sign in</a></p>

            <?php elseif ($page === "reset"): ?>
                <form method="POST" class="auth-form">
                    <label class="lbl">New password</label>
                    <input type="password" name="password" class="inp" required>
                    <button type="submit" name="reset" class="btn btn-primary btn-fat">Update password</button>
                </form>

            <?php else: ?>
                <form method="POST" class="auth-form">
                    <label class="lbl">Username</label>
                    <input name="username" class="inp" placeholder="your username" autocomplete="username" required>

                    <label class="lbl">Password</label>
                    <input type="password" name="password" class="inp" placeholder="••••••••" autocomplete="current-password" required>

                    <button type="submit" name="login" class="btn btn-primary btn-fat">Sign in</button>
                </form>
                <p class="auth-switch">
                    <a href="auth.php?page=register">Create account</a>
                    &nbsp;·&nbsp;
                    <a href="auth.php?page=forgot">Forgot password?</a>
                </p>
            <?php endif; ?>
        </div>
    </div>
</body>
</html>
