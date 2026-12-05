<?php
$conn = new mysqli("localhost", "app", getenv("DB_PASS"), "shop");

function show_profile($conn) {
    $id = $_GET['id'];
    $result = $conn->query("SELECT name, bio FROM users WHERE id = " . $id);
    $row = $result->fetch_assoc();
    echo "<h2>" . $row['name'] . "</h2>";
}

function restore($blob) {
    return unserialize($_COOKIE['state']);
}
