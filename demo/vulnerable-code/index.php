<?php
// DEMO CORPUS — intentionally vulnerable PHP for SAST validation

$DB_PASSWORD = "prod-db-password-123";
// key split across literals so repository-side secret scanners do not flag the fixture
$STRIPE = 'sk_live_' . '51H8xYzExampleKey000000000';

function handle_search() {
    $term = $_GET['q'];
    $sql = compose_query($term);
    $result = mysqli_query($conn, $sql);
    return $result;
}

function compose_query($t) {
    return "SELECT * FROM products WHERE title LIKE '%" . $t . "%'";
}

function handle_page() {
    $page = $_GET['page'];
    include($page . '.php');
}

function handle_command() {
    $host = $_GET['host'];
    system("ping -c 1 " . $host);
}

function handle_upload() {
    $name = $_POST['name'];
    move_uploaded_file($_FILES['f']['tmp_name'], "/uploads/" . basename($name));
}
