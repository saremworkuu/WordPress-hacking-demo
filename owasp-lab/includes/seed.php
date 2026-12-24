<?php
/**
 * Lab database schema and fake data seeder.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Create/reset lab tables, fake users, sample posts, and seeded rows.
 */
function lab_seed_data(): void {
	global $wpdb;

	require_once ABSPATH . 'wp-admin/includes/upgrade.php';

	$charset_collate = $wpdb->get_charset_collate();
	$items_table     = $wpdb->prefix . 'lab_items';
	$secrets_table   = $wpdb->prefix . 'lab_secrets';

	$sql_items = "CREATE TABLE {$items_table} (
		id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
		name varchar(100) NOT NULL,
		price decimal(10,2) NOT NULL DEFAULT 0.00,
		PRIMARY KEY  (id)
	) {$charset_collate};";

	$sql_secrets = "CREATE TABLE {$secrets_table} (
		id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
		label varchar(100) NOT NULL,
		value varchar(255) NOT NULL,
		PRIMARY KEY  (id)
	) {$charset_collate};";

	dbDelta( $sql_items );
	dbDelta( $sql_secrets );

	// Seed lab-only users: admin (Administrator), alice (Editor), bob (Subscriber).
	$users = array(
		array(
			'user_login' => 'admin',
			'user_pass'  => 'Lab!pass',
			'user_email' => 'a@lab.test',
			'role'       => 'administrator',
		),
		array(
			'user_login' => 'alice',
			'user_pass'  => 'Alice!lab1',
			'user_email' => 'alice@lab.test',
			'role'       => 'editor',
		),
		array(
			'user_login' => 'bob',
			'user_pass'  => 'Bob!lab1',
			'user_email' => 'bob@lab.test',
			'role'       => 'subscriber',
		),
	);

	$author_ids = array();
	foreach ( $users as $user_spec ) {
		$existing = get_user_by( 'login', $user_spec['user_login'] );
		if ( $existing instanceof WP_User ) {
			$existing->set_role( $user_spec['role'] );
			$author_ids[ $user_spec['user_login'] ] = $existing->ID;
		} else {
			$uid = wp_insert_user(
				array(
					'user_login' => $user_spec['user_login'],
					'user_pass'  => $user_spec['user_pass'],
					'user_email' => $user_spec['user_email'],
					'role'       => $user_spec['role'],
				)
			);
			if ( ! is_wp_error( $uid ) ) {
				$author_ids[ $user_spec['user_login'] ] = (int) $uid;
			}
		}
	}

	// Remove previously seeded sample posts before re-creating 5 fresh ones.
	$seeded_posts = get_posts(
		array(
			'post_type'      => 'post',
			'post_status'    => 'any',
			'posts_per_page' => -1,
			'meta_key'       => '_lab_seeded',
			'meta_value'     => '1',
			'fields'         => 'ids',
		)
	);
	foreach ( $seeded_posts as $post_id ) {
		wp_delete_post( (int) $post_id, true );
	}

	$admin_id = $author_ids['admin'] ?? 1;
	$alice_id = $author_ids['alice'] ?? $admin_id;

	$sample_posts = array(
		array(
			'post_title'   => 'Welcome to the OWASP WordPress Lab',
			'post_content' => 'This is a seeded announcement post for authorized local security testing.',
			'post_author'  => $admin_id,
		),
		array(
			'post_title'   => 'Q1 Internal Audit Schedule',
			'post_content' => 'Fake internal schedule used as an admin-owned target post.',
			'post_author'  => $admin_id,
		),
		array(
			'post_title'   => 'Editorial Style Guide (Draft Notes)',
			'post_content' => 'Sample editor post authored by Alice for role-based access testing.',
			'post_author'  => $alice_id,
		),
		array(
			'post_title'   => 'New Lab Shop Inventory',
			'post_content' => 'Ten fake hardware and training items have been added to the catalog.',
			'post_author'  => $alice_id,
		),
		array(
			'post_title'   => 'Workshop Rules of Engagement',
			'post_content' => 'All exercises run strictly against 127.0.0.1:8080 using fake data.',
			'post_author'  => $admin_id,
		),
	);

	foreach ( $sample_posts as $post_data ) {
		$new_post_id = wp_insert_post(
			array(
				'post_title'   => $post_data['post_title'],
				'post_content' => $post_data['post_content'],
				'post_status'  => 'publish',
				'post_type'    => 'post',
				'post_author'  => $post_data['post_author'],
			)
		);
		if ( ! is_wp_error( $new_post_id ) && $new_post_id > 0 ) {
			update_post_meta( $new_post_id, '_lab_seeded', '1' );
		}
	}

	// Reset and seed {prefix}lab_items with 10 fake rows.
	$wpdb->query( "TRUNCATE TABLE {$items_table}" );
	$items = array(
		array( 'name' => 'USB Rubber Ducky (Lab)', 'price' => 49.99 ),
		array( 'name' => 'Wi-Fi Pineapple Nano (Lab)', 'price' => 99.00 ),
		array( 'name' => 'Proxmark3 Kit (Lab)', 'price' => 149.50 ),
		array( 'name' => 'Hardware Security Key', 'price' => 25.00 ),
		array( 'name' => 'Faraday Pouch', 'price' => 14.95 ),
		array( 'name' => 'Serial UART Adapter', 'price' => 9.50 ),
		array( 'name' => 'Logic Analyzer 8ch', 'price' => 19.99 ),
		array( 'name' => 'RFID Clone Pack', 'price' => 12.00 ),
		array( 'name' => 'Network Tap', 'price' => 59.00 ),
		array( 'name' => 'Workshop Field Notebook', 'price' => 7.50 ),
	);
	foreach ( $items as $item ) {
		$wpdb->insert(
			$items_table,
			$item,
			array( '%s', '%f' )
		);
	}

	// Reset and seed {prefix}lab_secrets with 3 fake rows including FLAG{a03_union_secret}.
	$wpdb->query( "TRUNCATE TABLE {$secrets_table}" );
	$secrets = array(
		array(
			'label' => 'staging_note',
			'value' => 'internal-staging-only-fake-token',
		),
		array(
			'label' => 'a03_flag',
			'value' => lab_flag( 'a03' ),
		),
		array(
			'label' => 'backup_hint',
			'value' => 'check-lab-notes-fake-entry',
		),
	);
	foreach ( $secrets as $secret ) {
		$wpdb->insert(
			$secrets_table,
			$secret,
			array( '%s', '%s' )
		);
	}
}
