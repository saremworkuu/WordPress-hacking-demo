<?php
/**
 * A02:2021 - Cryptographic Failures (Unsalted MD5 PINs & Hardcoded API Key).
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! defined( 'LAB_API_KEY' ) ) {
	// VULNERABLE: Hardcoded fake API key constant committed in source code.
	define( 'LAB_API_KEY', 'sk_live_fake_1234abcd' );
}

/**
 * Shortcode [lab_pin_form] allowing a logged-in user to store a 4-digit PIN in usermeta.
 */
add_shortcode( 'lab_pin_form', 'lab_a02_pin_form_shortcode' );

function lab_a02_pin_form_shortcode(): string {
	if ( ! is_user_logged_in() ) {
		return '<p>Please log in to set your 4-digit PIN.</p>';
	}

	$uid     = get_current_user_id();
	$message = '';

	if ( isset( $_POST['lab_pin'] ) ) {
		$raw_pin = (string) wp_unslash( $_POST['lab_pin'] );

		if ( lab_secure() ) {
			// FIX: Verify nonce, validate 4-digit format, and hash PIN with salted, slow wp_hash_password().
			if ( ! isset( $_POST['lab_pin_nonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['lab_pin_nonce'] ) ), 'lab_save_pin' ) ) {
				$message = '<p>Invalid security token.</p>';
			} elseif ( ! preg_match( '/^\d{4}$/', $raw_pin ) ) {
				$message = '<p>PIN must be exactly 4 digits.</p>';
			} else {
				$hash = wp_hash_password( $raw_pin );
				update_user_meta( $uid, 'lab_pin', $hash );
				$message = '<p>PIN saved securely using <code>wp_hash_password()</code>.</p>';
			}
		} else {
			// VULNERABLE: Stores 4-digit PIN using fast, unsalted md5() without nonce verification.
			$hash = md5( $raw_pin );
			update_user_meta( $uid, 'lab_pin', $hash );
			$message = '<p>PIN saved (MD5): <code>' . esc_html( $hash ) . '</code></p>';
		}
	}

	ob_start();
	?>
	<div class="owasp-lab-pin-form">
		<h3>Set 4-Digit Lab PIN</h3>
		<?php echo $message; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
		<form method="post" action="">
			<?php wp_nonce_field( 'lab_save_pin', 'lab_pin_nonce' ); ?>
			<label for="lab-pin-input">4-digit PIN:</label>
			<input type="text" id="lab-pin-input" name="lab_pin" maxlength="4" pattern="\d{4}" required />
			<button type="submit">Save PIN</button>
		</form>
	</div>
	<?php
	return (string) ob_get_clean();
}

/**
 * Shortcode [lab_crypto_debug] demonstrating hardcoded secret exposure vs environment variable.
 */
add_shortcode( 'lab_crypto_debug', 'lab_a02_crypto_debug_shortcode' );

function lab_a02_crypto_debug_shortcode(): string {
	ob_start();
	?>
	<div class="owasp-lab-crypto-debug">
		<h3>Crypto &amp; Secrets Debug</h3>
	<?php
	if ( lab_secure() ) {
		// FIX: Read secret from environment variable and never expose raw key in output.
		$env_key = getenv( 'LAB_API_KEY' );
		$status  = ( false !== $env_key && '' !== $env_key ) ? 'configured (redacted)' : 'not set in environment';
		echo '<p>API Key Status: <code>' . esc_html( $status ) . '</code></p>';
	} else {
		// VULNERABLE: Exposes hardcoded LAB_API_KEY constant on a debug page.
		echo '<p>API Key (hardcoded): <code>' . esc_html( LAB_API_KEY ) . '</code></p>';
	}
	echo '</div>';

	return (string) ob_get_clean();
}

/**
 * Register the "Crypto & PINs" admin submenu page under "OWASP Lab".
 */
add_action(
	'admin_menu',
	static function (): void {
		add_submenu_page(
			'owasp-lab',
			__( 'Crypto & PINs', 'owasp-lab' ),
			__( 'Crypto & PINs', 'owasp-lab' ),
			'manage_options',
			'owasp-lab-crypto',
			'lab_a02_render_admin_page'
		);
	}
);

/**
 * Render the admin Crypto & PINs page showing stored PIN hashes and FLAG{a02_cracked_md5}.
 */
function lab_a02_render_admin_page(): void {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}

	$users     = get_users( array( 'fields' => array( 'ID', 'user_login' ) ) );
	$shown_pin = false;
	?>
	<div class="wrap">
		<h1><?php echo esc_html__( 'OWASP Lab — Crypto & PINs (A02)', 'owasp-lab' ); ?></h1>
		<table class="widefat striped" style="max-width:700px;margin-top:12px;">
			<thead>
				<tr>
					<th>User</th>
					<th>Stored <code>lab_pin</code> Hash</th>
				</tr>
			</thead>
			<tbody>
			<?php foreach ( $users as $u ) : ?>
				<?php
				$pin_hash = (string) get_user_meta( (int) $u->ID, 'lab_pin', true );
				if ( '' !== $pin_hash ) {
					$shown_pin = true;
				}
				?>
				<tr>
					<td><?php echo esc_html( $u->user_login ); ?></td>
					<td><code><?php echo '' !== $pin_hash ? esc_html( $pin_hash ) : '—'; ?></code></td>
				</tr>
			<?php endforeach; ?>
			</tbody>
		</table>

		<?php if ( $shown_pin ) : ?>
			<div class="notice notice-info" style="margin-top:16px;">
				<p><strong>Flag:</strong> <code><?php echo esc_html( lab_flag( 'a02' ) ); ?></code></p>
			</div>
		<?php else : ?>
			<p style="margin-top:12px;">No <code>lab_pin</code> hashes stored yet. Use the <code>[lab_pin_form]</code> shortcode to save a 4-digit PIN.</p>
		<?php endif; ?>

		<hr />
		<?php echo lab_a02_crypto_debug_shortcode(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
	</div>
	<?php
}
