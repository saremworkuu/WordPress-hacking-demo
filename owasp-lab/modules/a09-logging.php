<?php
/**
 * A09:2021 - Security Logging and Monitoring Failures (Blind Spots & Log Injection).
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Return the path to the lab audit log file inside the plugin directory.
 */
function lab_a09_log_path(): string {
	return dirname( __DIR__ ) . '/lab-audit.log';
}

/**
 * Append a structured, sanitized entry to the lab audit log file.
 */
function lab_a09_write_log( string $event, string $user, string $details = '' ): void {
	$ip         = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : 'unknown';
	$clean_user = sanitize_key( $user );
	$clean_evt  = sanitize_key( $event );
	$timestamp  = gmdate( 'c' );

	$line = sprintf(
		'[%s] event=%s user=%s ip=%s',
		$timestamp,
		$clean_evt,
		'' !== $clean_user ? $clean_user : 'empty',
		$ip
	);

	if ( '' !== $details ) {
		// Strip newlines and control chars to prevent log injection.
		$safe_details = preg_replace( '/[\r\n\t]+/', ' ', sanitize_text_field( $details ) );
		$line        .= ' details=' . $safe_details;
	}

	file_put_contents( lab_a09_log_path(), $line . PHP_EOL, FILE_APPEND | LOCK_EX );
}

/**
 * Hook wp_login_failed.
 */
add_action(
	'wp_login_failed',
	static function ( string $username ): void {
		if ( lab_secure() ) {
			// FIX: Log failed login attempts with sanitized username, IP, and timestamp.
			lab_a09_write_log( 'login_failed', $username );
		} else {
			// VULNERABLE: Failed logins are silently ignored, creating a monitoring blind spot.
			return;
		}
	}
);

/**
 * Hook set_user_role for role changes.
 */
add_action(
	'set_user_role',
	static function ( int $user_id, string $role, array $old_roles ): void {
		if ( lab_secure() ) {
			// FIX: Log role changes with sanitized user login, old/new roles, IP, and timestamp.
			$user  = get_userdata( $user_id );
			$login = $user instanceof WP_User ? $user->user_login : 'uid_' . $user_id;
			$prev  = ! empty( $old_roles ) ? implode( ',', array_map( 'sanitize_key', $old_roles ) ) : 'none';
			lab_a09_write_log(
				'role_changed',
				$login,
				sprintf( 'from=%s to=%s', $prev, sanitize_key( $role ) )
			);
		} else {
			// VULNERABLE: Role changes are not logged at all.
			return;
		}
	},
	10,
	3
);

/**
 * Shortcode [lab_log_demo] demonstrating raw error_log() injection vs structured sanitized logging.
 */
add_shortcode( 'lab_log_demo', 'lab_a09_log_demo_shortcode' );

function lab_a09_log_demo_shortcode(): string {
	ob_start();
	?>
	<div class="owasp-lab-log-demo">
		<h3>Logging &amp; Monitoring Demo</h3>
		<form method="post" action="">
			<label for="lab-log-user">Username:</label>
			<input type="text" id="lab-log-user" name="lab_log_user" value="" />
			<button type="submit">Submit Attempt</button>
		</form>
	<?php

	if ( isset( $_POST['lab_log_user'] ) ) {
		$raw_user = (string) wp_unslash( $_POST['lab_log_user'] );

		if ( lab_secure() ) {
			// FIX: Sanitize username with sanitize_key() and write structured log line to lab-audit.log.
			$clean_user = sanitize_key( $raw_user );
			lab_a09_write_log( 'demo_attempt', $clean_user );
			echo '<p>Logged structured entry for user: <code>' . esc_html( $clean_user ) . '</code></p>';
		} else {
			// VULNERABLE: Writes raw unsanitized user input to error_log(), allowing CRLF log injection.
			error_log( '[lab] Login attempt: ' . $raw_user );
			echo '<p>Attempt processed (written raw to PHP error_log; failed logins &amp; role changes remain unlogged).</p>';
			echo '<p><strong>Flag:</strong> <code>' . esc_html( lab_flag( 'a09' ) ) . '</code></p>';
		}
	}

	echo '</div>';

	return (string) ob_get_clean();
}

/**
 * Register the "Audit Log" admin submenu page under "OWASP Lab".
 */
add_action(
	'admin_menu',
	static function (): void {
		add_submenu_page(
			'owasp-lab',
			__( 'Audit Log', 'owasp-lab' ),
			__( 'Audit Log', 'owasp-lab' ),
			'manage_options',
			'owasp-lab-audit-log',
			'lab_a09_render_audit_log_page'
		);
	}
);

/**
 * Render the admin Audit Log page showing the last 50 entries from lab-audit.log.
 */
function lab_a09_render_audit_log_page(): void {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}

	$log_file = lab_a09_log_path();
	$entries  = array();

	if ( file_exists( $log_file ) && is_readable( $log_file ) ) {
		$lines = file( $log_file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES );
		if ( is_array( $lines ) ) {
			$entries = array_slice( $lines, -50 );
		}
	}
	?>
	<div class="wrap">
		<h1><?php echo esc_html__( 'OWASP Lab — Audit Log (Last 50 Entries)', 'owasp-lab' ); ?></h1>
		<?php if ( ! lab_secure() ) : ?>
			<div class="notice notice-warning">
				<p><?php echo esc_html__( 'Secure mode is OFF: failed logins and role changes are currently not being logged.', 'owasp-lab' ); ?></p>
			</div>
		<?php endif; ?>
		<?php if ( empty( $entries ) ) : ?>
			<p><?php echo esc_html__( 'No audit log entries recorded yet.', 'owasp-lab' ); ?></p>
		<?php else : ?>
			<pre style="background:#111;color:#eee;padding:12px;overflow:auto;max-height:500px;"><?php echo esc_html( implode( "\n", $entries ) ); ?></pre>
		<?php endif; ?>
	</div>
	<?php
}
