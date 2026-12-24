<?php
/**
 * A09:2021 - Security Logging and Monitoring Failures (Blind Spots & Log Injection).
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

function wp_owasp_a09_log_path(): string {
	return dirname( __DIR__ ) . '/nordwind-audit.log';
}

function wp_owasp_a09_write_log( string $event, string $user, string $details = '' ): void {
	$ip         = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : 'unknown';
	$clean_user = sanitize_key( $user );
	$line       = sprintf(
		'[%s] event=%s user=%s ip=%s',
		gmdate( 'c' ),
		sanitize_key( $event ),
		'' !== $clean_user ? $clean_user : 'empty',
		$ip
	);

	if ( '' !== $details ) {
		$line .= ' details=' . preg_replace( '/[\r\n\t]+/', ' ', sanitize_text_field( $details ) );
	}

	file_put_contents( wp_owasp_a09_log_path(), $line . PHP_EOL, FILE_APPEND | LOCK_EX );
}

add_action(
	'wp_login_failed',
	static function ( string $username ): void {
		if ( wp_owasp_is_fixed( 'A09' ) ) {
			// FIX: Record failed login with sanitized username, IP, and timestamp.
			wp_owasp_a09_write_log( 'login_failed', $username );
		} else {
			// VULNERABLE: Failed logins are not logged.
			return;
		}
	}
);

add_action(
	'set_user_role',
	static function ( int $user_id, string $role, array $old_roles ): void {
		if ( wp_owasp_is_fixed( 'A09' ) ) {
			// FIX: Record role changes with sanitized user login, old/new role, IP, and timestamp.
			$user  = get_userdata( $user_id );
			$login = $user instanceof WP_User ? $user->user_login : 'uid_' . $user_id;
			$prev  = ! empty( $old_roles ) ? implode( ',', array_map( 'sanitize_key', $old_roles ) ) : 'none';
			wp_owasp_a09_write_log( 'role_changed', $login, sprintf( 'from=%s to=%s', $prev, sanitize_key( $role ) ) );
		} else {
			// VULNERABLE: Role changes are not logged.
			return;
		}
	},
	10,
	3
);

add_shortcode( 'nordwind_log_demo', 'wp_owasp_a09_log_demo_shortcode' );

function wp_owasp_a09_log_demo_shortcode(): string {
	ob_start();
	?>
	<div class="wp-owasp-a09">
		<h3>Nordwind Audit Log Demo</h3>
		<form method="post" action="">
			<label for="nw-log-user">Username:</label>
			<input type="text" id="nw-log-user" name="nw_log_user" />
			<button type="submit">Submit</button>
		</form>
	<?php
	if ( isset( $_POST['nw_log_user'] ) ) {
		$raw_user = (string) wp_unslash( $_POST['nw_log_user'] );
		if ( wp_owasp_is_fixed( 'A09' ) ) {
			// FIX: Sanitize with sanitize_key() and write structured log entry to nordwind-audit.log.
			$clean = sanitize_key( $raw_user );
			wp_owasp_a09_write_log( 'demo_attempt', $clean );
			echo '<p>Structured entry logged for <code>' . esc_html( $clean ) . '</code>.</p>';
		} else {
			// VULNERABLE: Writes raw unsanitized user input to error_log(), enabling CRLF log injection.
			error_log( '[nordwind] Login attempt: ' . $raw_user );
			echo '<p>Raw input passed to error_log() (failed logins &amp; role changes remain unlogged). Flag: <code>FLAG{a09_blind_spot}</code></p>';
		}
	}
	echo '</div>';
	return (string) ob_get_clean();
}

add_action(
	'admin_menu',
	static function (): void {
		add_management_page(
			__( 'Nordwind Audit Log', 'wp-owasp-lab' ),
			__( 'Nordwind Audit Log', 'wp-owasp-lab' ),
			'manage_options',
			'wp-owasp-audit-log',
			'wp_owasp_a09_render_log_page'
		);
	}
);

function wp_owasp_a09_render_log_page(): void {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}
	$log_file = wp_owasp_a09_log_path();
	$entries  = array();
	if ( file_exists( $log_file ) && is_readable( $log_file ) ) {
		$lines = file( $log_file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES );
		if ( is_array( $lines ) ) {
			$entries = array_slice( $lines, -50 );
		}
	}
	?>
	<div class="wrap">
		<h1><?php echo esc_html__( 'Nordwind Audit Log (Last 50 Entries)', 'wp-owasp-lab' ); ?></h1>
		<?php if ( ! wp_owasp_is_fixed( 'A09' ) ) : ?>
			<div class="notice notice-warning"><p>A09 is in Vulnerable mode: failed logins and role changes are not being logged.</p></div>
		<?php endif; ?>
		<pre style="background:#111;color:#eee;padding:12px;overflow:auto;max-height:500px;"><?php echo esc_html( ! empty( $entries ) ? implode( "\n", $entries ) : 'No entries yet.' ); ?></pre>
	</div>
	<?php
}
