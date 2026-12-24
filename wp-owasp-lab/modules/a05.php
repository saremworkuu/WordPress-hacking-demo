<?php
/**
 * A05:2021 - Security Misconfiguration (Exposed Backup, Open REST Users, Verbose Errors).
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

function wp_owasp_a05_backup_path(): string {
	return dirname( __DIR__ ) . '/nordwind-backup.sql.bak';
}

add_action(
	'init',
	static function (): void {
		$backup_file = wp_owasp_a05_backup_path();

		if ( wp_owasp_is_fixed( 'A05' ) ) {
			// FIX: Remove exposed SQL backup file from the public plugin folder.
			if ( file_exists( $backup_file ) ) {
				wp_delete_file( $backup_file );
			}
		} else {
			// VULNERABLE: Writes a dummy backup file with fake Nordwind data into the web-accessible plugin directory.
			if ( ! file_exists( $backup_file ) ) {
				$sql  = "-- Nordwind Outdoor Gear Fake Backup (Lab Only)\n";
				$sql .= "INSERT INTO wp_lab_secrets (label, value) VALUES ('a05_flag', 'FLAG{a05_config_leak}');\n";
				$sql .= "INSERT INTO wp_users_fake (user_login, role) VALUES ('jordan.ferris', 'administrator'), ('maya.chen', 'editor');\n";
				file_put_contents( $backup_file, $sql );
			}
		}
	}
);

add_filter(
	'rest_pre_dispatch',
	static function ( $result, WP_REST_Server $server, WP_REST_Request $request ) {
		if ( null !== $result ) {
			return $result;
		}

		if ( 0 === strpos( $request->get_route(), '/wp/v2/users' ) ) {
			if ( wp_owasp_is_fixed( 'A05' ) ) {
				// FIX: Require authenticated user with list_users capability for REST user enumeration.
				if ( ! is_user_logged_in() || ! current_user_can( 'list_users' ) ) {
					return new WP_Error(
						'rest_forbidden',
						__( 'You are not allowed to list users.', 'wp-owasp-lab' ),
						array( 'status' => is_user_logged_in() ? 403 : 401 )
					);
				}
			} else {
				// VULNERABLE: /wp/v2/users left open to unauthenticated requests, exposing all Nordwind usernames.
				return $result;
			}
		}

		return $result;
	},
	10,
	3
);

add_shortcode( 'nordwind_config_demo', 'wp_owasp_a05_config_demo_shortcode' );

function wp_owasp_a05_config_demo_shortcode(): string {
	ob_start();
	?>
	<div class="wp-owasp-a05">
		<h3>System Diagnostics</h3>
		<p><a href="?nw_err=1">Trigger diagnostic check</a></p>
	<?php
	if ( isset( $_GET['nw_err'] ) && '1' === $_GET['nw_err'] ) {
		if ( wp_owasp_is_fixed( 'A05' ) ) {
			// FIX: Suppress verbose PHP errors and show generic message.
			@ini_set( 'display_errors', '0' );
			echo '<p>An unexpected error occurred. Please contact support.</p>';
		} else {
			// VULNERABLE: Leaks filesystem path, PHP version, and DB prefix.
			global $wpdb;
			echo '<pre>';
			echo 'File: ' . __FILE__ . "\n";
			echo 'PHP: ' . PHP_VERSION . "\n";
			echo 'DB Prefix: ' . $wpdb->prefix . "\n";
			echo '</pre>';
		}
	}
	echo '</div>';
	return (string) ob_get_clean();
}
