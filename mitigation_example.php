<?php
/**
 * =============================================================================
 *  Contoh Mitigasi SQLi — Implementasi Rentan vs. Aman
 *  Repositori : sqli-research
 *  Bahasa     : PHP 8.x dengan PDO (PHP Data Objects)
 * =============================================================================
 *
 *  File ini mendemonstrasikan MENGAPA SQL Injection terjadi dan BAGAIMANA
 *  Prepared Statements mengeliminasinya di level struktural, bukan sekadar
 *  dengan melakukan escaping karakter.
 *
 *  Perbaikan standar industri adalah Parameterized Queries (Prepared Statements)
 *  via PDO atau MySQLi. Ini memisahkan STRUKTUR KUERI dari DATA PENGGUNA
 *  sehingga engine database tidak pernah menginterpretasikan input sebagai
 *  sintaks SQL.
 * =============================================================================
 */


// =============================================================================
//  ❌  BAGIAN 1 — KODE RENTAN  (Anti-Pola String Concatenation)
// =============================================================================
//
//  Developer mempercayai input pengguna mentah dan membangun string SQL secara
//  dinamis. Penyerang yang mengendalikan $username dapat mengakhiri kueri yang
//  dimaksud dan menambahkan SQL sembarang — termasuk payload berbasis SLEEP
//  yang ada dalam PoC kita.
//
//  Contoh input berbahaya:
//    username = admin') AND IF(1=1, SLEEP(3), 0) #
//
//  Kueri yang dikirim ke MySQL:
//    SELECT * FROM users WHERE username=('admin') AND IF(1=1,SLEEP(3),0) #')
//                                        ↑ penyerang sepenuhnya menguasai wilayah ini
// =============================================================================

function vulnerable_login(mysqli $conn, string $username, string $password): bool
{
    // ⚠️  RENTAN: $username diinterpolasi langsung — jangan pernah lakukan ini.
    $query = "SELECT * FROM users WHERE username=('" . $username . "') AND password='" . $password . "'";

    $result = $conn->query($query);

    // Baris apapun yang dikembalikan → login "berhasil" (juga mudah dilewati)
    return $result && $result->num_rows > 0;
}


// =============================================================================
//  ✅  BAGIAN 2 — KODE AMAN  (PDO Prepared Statements)
// =============================================================================
//
//  BAGAIMANA PDO MENETRALISIR SQLi — langkah demi langkah:
//
//  1. STRUKTUR KUERI DIKIRIM TERLEBIH DAHULU
//     $pdo->prepare("... WHERE username = :username AND password = :password")
//     Database mengompilasi dan mengunci template kueri. Pada titik ini,
//     database sudah mengetahui dengan tepat di mana identifier, operator,
//     dan literal berada — sebelum melihat data pengguna sama sekali.
//
//  2. DATA DIKIRIM SECARA TERPISAH SEBAGAI NILAI BERTIPE
//     $stmt->bindParam(':username', $username, PDO::PARAM_STR)
//     Nilai tiba sebagai scalar string mentah — engine database memperlakukannya
//     sebagai DATA VALUE, bukan sebagai sintaks SQL. Tidak ada langkah parsing
//     di mana karakter injeksi seperti ', --, ) atau SLEEP() memperoleh makna.
//
//  3. MENGAPA ESCAPING SAJA TIDAK CUKUP
//     Fungsi seperti mysqli_real_escape_string() hanya melakukan escape pada
//     karakter berbahaya yang diketahui, tetapi bergantung pada encoding dan
//     dapat dilewati pada character set non-standar (mis. serangan multibyte GBK).
//     Prepared statements kebal karena pemisahannya bersifat arsitektural,
//     bukan leksikal.
//
//  4. MANFAAT SEKUNDER — PERFORMA
//     Pemanggilan berulang menggunakan kembali rencana kueri yang telah
//     dikompilasi, mengurangi overhead pada database.
// =============================================================================

function secure_login(PDO $pdo, string $username, string $password): bool
{
    // Template kueri menggunakan placeholder bernama (:username, :password).
    // Tidak ada data pengguna di sini — hanya SQL struktural dengan marker placeholder.
    $sql = "SELECT id FROM users WHERE username = :username AND password = :password";

    // prepare() mengirimkan template ke engine DB untuk dikompilasi.
    // Sejak saat ini, struktur kueri bersifat immutable (tidak dapat diubah).
    $stmt = $pdo->prepare($sql);

    // bindParam() mengasosiasikan variabel PHP dengan placeholder DAN mendeklarasikan
    // tipe yang diharapkan (PARAM_STR). DB memperlakukannya sebagai string literal,
    // bukan sebagai sintaks SQL — terlepas dari karakter apa yang dikandungnya.
    $stmt->bindParam(':username', $username, PDO::PARAM_STR);
    $stmt->bindParam(':password', $password, PDO::PARAM_STR);

    // execute() hanya mengirimkan nilai DATA ke kueri yang telah dikompilasi.
    // Bahkan jika $username = "admin') AND SLEEP(3) #", engine DB melihat:
    //   WHERE username = <string: "admin') AND SLEEP(3) #">
    //                              ↑ diperlakukan sebagai teks biasa, bukan diurai sebagai SQL
    $stmt->execute();

    // fetchColumn() mengembalikan kolom pertama dari baris pertama, atau false.
    return (bool) $stmt->fetchColumn();
}


// =============================================================================
//  BOOTSTRAP KONEKSI PDO  (referensi konfigurasi aman)
// =============================================================================

function create_pdo_connection(): PDO
{
    $dsn     = 'mysql:host=127.0.0.1;dbname=app_db;charset=utf8mb4';
    $db_user = 'app_user';
    $db_pass = getenv('DB_PASSWORD'); // Jangan pernah hardcode kredensial

    $options = [
        // Lempar exception saat terjadi error DB, bukan kegagalan diam-diam
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        // Kembalikan baris sebagai associative array secara default
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        // Nonaktifkan emulated prepares — gunakan prepared statements
        // di level DB yang sesungguhnya.
        // Ini krusial: emulated prepares masih melakukan concatenation secara internal.
        PDO::ATTR_EMULATE_PREPARES   => false,
    ];

    return new PDO($dsn, $db_user, $db_pass, $options);
}
