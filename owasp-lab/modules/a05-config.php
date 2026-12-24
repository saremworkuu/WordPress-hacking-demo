<?php
/**
 * A05:2021 - Security Misconfiguration (Exposed Backup, Verbose Errors, REST User Enumeration).
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Manage the dummy backup file and REST users endpoint restriction based on lab_secure().
 */
add_action( 'init', 'lab_a05_sync_config_state' );

function lab_a05_backup_path(): string {
	return dirname( __DIR__ ) . '/lab-backup.sql.bak';
}

function lab_a05_sync_config_state(): void {
	$backup_file = lab_a05_backup_path();

	if ( lab_secure() ) {
		// FIX: Remove exposed backup file from the public plugin directory.
		if ( file_exists( $backup_file ) ) {
			wp_delete_file( $backup_file );
		}
	} else {
		// VULNERABLE: Write a dummy SQL backup containing fake data and the A05 flag into the web-accessible plugin directory.
		if ( ! file_exists( $backup_file ) ) {
			$dummy_sql  = "-- Fake Lab Database Backup (DO NOT USE IN PRODUCTION)\n";
			$dummy_sql .= "-- Generated for OWASP A05 Security Misconfiguration Lab\n";
			$dummy_sql .= "INSERT INTO wp_lab_secrets (label, value) VALUES ('a05_flag', '" . lab_flag( 'a05' ) . "');\n";
			$dummy_sql .= "INSERT INTO wp_users_fake (user_login, user_email) VALUES ('admin', 'a@lab.test'), ('bob', 'bob@lab.test');\n";

			file_put_contents( $backup_file, $dummy_sql );
		}
	}
}

/**
 * Restrict /wp/v2/users REST endpoint in secure mode; leave open in vulnerable mode.
 */
add_filter(
	'rest_pre_dispatch',
	static function ( $result, WP_REST_Server $server, WP_REST_Request $request ) {
		if ( null !== $result ) {
			return $result;
		}

		$route = $request->get_route();
		if ( 0 === strpos( $route, '/wp/v2/users' ) ) {
			if ( lab_secure() ) {
				// FIX: Require an authenticated user with the list_users capability for REST user endpoints.
				if ( ! is_user_logged_in() || ! current_user_can( 'list_users' ) ) {
					return new WP_Error(
						'rest_forbidden',
						__( 'You are not allowed to list users.', 'owasp-lab' ),
						array( 'status' => is_user_logged_in() ? 403 : 401 )
					);
				}
			} else {
				// VULNERABLE: REST /wp/v2/users endpoint is left unrestricted for unauthenticated user enumeration.
				return $result;
			}
		}

		return $result;
	},
	10,
	3
);

/**
 * Shortcode [lab_config_demo] demonstrating verbose error disclosure vs generic error handling.
 */
add_shortcode( 'lab_config_demo', 'lab_a05_config_demo_shortcode' );

function lab_a05_config_demo_shortcode(): string {
	ob_start();
	?>
	<div class="owasp-lab-config-demo">
		<h3>Configuration &amp; Error Handling Demo</h3>
		<p><a href="?trigger_err=1">Trigger demo error</a></p>
	<?php

	if ( isset( $_GET['trigger_err'] ) && '1' === $_GET['trigger_err'] ) {
		if ( lab_secure() ) {
			// FIX: Suppress verbose PHP errors and return a generic message without internal paths or versions.
			@ini_set( 'display_errors', '0' );
			echo '<p class="lab-error-generic">An unexpected error occurred. Please contact an administrator.</p>';
		} else {
			// VULNERABLE: Enable verbose error display and leak internal file path, PHP version, and DB table prefix.
			@ini_set( 'display_errors', '1' );
			error_reporting( E_ALL );

			global $wpdb;
			$undefined_var = $lab_nonexistent_variable_for_demo; // Intentionally triggers PHP warning.
			echo '<pre class="lab-error-verbose">';
			echo 'File: ' . __FILE__ . "\n";
			echo 'PHP: ' . PHP_VERSION . "\n";
			echo 'DB Prefix: ' . $wpdb->prefix . "\n";
			echo 'Backup URL: ' . plugins_url( 'lab-backup.sql.bak', dirname( __DIR__ ) . '/owasp-lab.php' ) . "\n";
			echo '</pre>';
		}
	}

	echo '</div>';

	return (string) ob_get_clean();
}
