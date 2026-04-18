<?php
/**
 * =============================================================================
 *  SQLi Mitigation Example — Vulnerable vs. Secure Implementation
 *  Repository : sqli-research
 *  Language   : PHP 8.x with PDO (PHP Data Objects)
 * =============================================================================
 *
 *  This file demonstrates WHY SQL Injection exists and HOW Prepared Statements
 *  eliminate it at a structural level, not just by escaping characters.
 *
 *  The industry-standard fix is Parameterized Queries (Prepared Statements)
 *  via PDO or MySQLi. This separates the QUERY STRUCTURE from USER DATA so
 *  the database engine never interprets input as SQL syntax.
 * =============================================================================
 */


// =============================================================================
//  ❌  PART 1 — VULNERABLE CODE  (String Concatenation Anti-Pattern)
// =============================================================================
//
//  The developer trusts raw user input and builds the SQL string dynamically.
//  An attacker controlling $username can terminate the intended query and
//  append arbitrary SQL — including the SLEEP-based payload in our PoC.
//
//  Example malicious input:
//    username = admin') AND IF(1=1, SLEEP(3), 0) #
//
//  Resulting query sent to MySQL:
//    SELECT * FROM users WHERE username=('admin') AND IF(1=1,SLEEP(3),0) #')
//                                        ↑ attacker fully controls this region
// =============================================================================

function vulnerable_login(mysqli $conn, string $username, string $password): bool
{
    // ⚠️  VULNERABLE: $username is interpolated directly — never do this.
    $query = "SELECT * FROM users WHERE username=('" . $username . "') AND password='" . $password . "'";

    $result = $conn->query($query);

    // Any row returned → login "succeeds" (trivially bypassable too)
    return $result && $result->num_rows > 0;
}


// =============================================================================
//  ✅  PART 2 — SECURE CODE  (PDO Prepared Statements)
// =============================================================================
//
//  HOW PDO NEUTRALIZES SQLi — step by step:
//
//  1. QUERY STRUCTURE IS SENT FIRST
//     $pdo->prepare("... WHERE username = :username AND password = :password")
//     The database compiles and locks the query template. At this point, the
//     database already knows exactly where identifiers, operators, and literals
//     are — before it has seen any user data at all.
//
//  2. DATA IS SENT SEPARATELY AS TYPED VALUES
//     $stmt->bindParam(':username', $username, PDO::PARAM_STR)
//     The value arrives as a raw string scalar — the database engine treats it
//     as a DATA VALUE, never as SQL syntax. There is no parsing step where
//     injection characters like ', --, ) or SLEEP() gain meaning.
//
//  3. WHY ESCAPING ALONE IS INSUFFICIENT
//     Functions like mysqli_real_escape_string() escape known dangerous chars,
//     but they are encoding-dependent and can be bypassed under non-standard
//     character sets (e.g., GBK multibyte attacks). Prepared statements are
//     immune because the separation is architectural, not lexical.
//
//  4. SECONDARY BENEFIT — PERFORMANCE
//     Repeated calls reuse the compiled query plan, reducing DB overhead.
// =============================================================================

function secure_login(PDO $pdo, string $username, string $password): bool
{
    // The query template uses named placeholders (:username, :password).
    // No user data appears here — just structural SQL with placeholder markers.
    $sql = "SELECT id FROM users WHERE username = :username AND password = :password";

    // prepare() sends the template to the DB engine for compilation.
    // From this moment, the query structure is immutable.
    $stmt = $pdo->prepare($sql);

    // bindParam() associates a PHP variable with a placeholder AND declares
    // its expected type (PARAM_STR). The DB treats it as a string literal,
    // never as SQL syntax — regardless of what characters it contains.
    $stmt->bindParam(':username', $username, PDO::PARAM_STR);
    $stmt->bindParam(':password', $password, PDO::PARAM_STR);

    // execute() sends only the DATA values to the pre-compiled query.
    // Even if $username = "admin') AND SLEEP(3) #", the DB engine sees:
    //   WHERE username = <string: "admin') AND SLEEP(3) #">
    //                              ↑ treated as plain text, not parsed as SQL
    $stmt->execute();

    // fetchColumn() returns the first column of the first row, or false.
    return (bool) $stmt->fetchColumn();
}


// =============================================================================
//  PDO CONNECTION BOOTSTRAP  (secure configuration reference)
// =============================================================================

function create_pdo_connection(): PDO
{
    $dsn     = 'mysql:host=127.0.0.1;dbname=app_db;charset=utf8mb4';
    $db_user = 'app_user';
    $db_pass = getenv('DB_PASSWORD'); // Never hardcode credentials

    $options = [
        // Throw exceptions on DB errors instead of silent failures
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        // Return rows as associative arrays by default
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        // Disable emulated prepares — use real DB-level prepared statements
        // This is critical: emulated prepares still concatenate internally.
        PDO::ATTR_EMULATE_PREPARES   => false,
    ];

    return new PDO($dsn, $db_user, $db_pass, $options);
}