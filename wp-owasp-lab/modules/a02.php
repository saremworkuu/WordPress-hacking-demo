<?php
/**
 * A02:2021 - Cryptographic Failures (Unsalted MD5 PINs & Hardcoded Fake API Key).
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! defined( 'NORDWIND_API_KEY' ) ) {
	// VULNERABLE: Hardcoded fake API key committed in plugin source.
	define( 'NORDWIND_API_KEY', 'sk_live_fake_nordwind_1234' );
}

add_shortcode( 'nordwind_pin', 'wp_owasp_a02_pin_shortcode' );

/**
 * Shortcode [nordwind_pin] storing a 4-digit member PIN and displaying API key status.
 */
function wp_owasp_a02_pin_shortcode(): string {
	if ( ! is_user_logged_in() ) {
		return '<p>Please log in as a Nordwind member to manage your 4-digit PIN.</p>';
	}

	$uid     = get_current_user_id();
	$message = '';

	if ( isset( $_POST['nordwind_pin'] ) ) {
		$raw_pin = (string) wp_unslash( $_POST['nordwind_pin'] );

		if ( wp_owasp_is_fixed( 'A02' ) ) {
			// FIX: Verify nonce, validate 4-digit PIN format, and hash with salted wp_hash_password().
			if ( ! isset( $_POST['nordwind_pin_nonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['nordwind_pin_nonce'] ) ), 'nordwind_save_pin' ) ) {
				$message = '<p>Invalid security token.</p>';
			} elseif ( ! preg_match( '/^\d{4}$/', $raw_pin ) ) {
				$message = '<p>PIN must be exactly 4 digits.</p>';
			} else {
				update_user_meta( $uid, 'nordwind_pin', wp_hash_password( $raw_pin ) );
				$message = '<p>PIN saved securely using <code>wp_hash_password()</code>.</p>';
			}
		} else {
			// VULNERABLE: Stores 4-digit PIN using fast, unsalted md5() without nonce check.
			$hash = md5( $raw_pin );
			update_user_meta( $uid, 'nordwind_pin', $hash );
			$message = '<p>PIN saved (MD5): <code>' . esc_html( $hash ) . '</code> | Flag: <code>FLAG{a02_cracked_md5}</code></p>';
		}
	}

	$stored = (string) get_user_meta( $uid, 'nordwind_pin', true );

	ob_start();
	?>
	<div class="wp-owasp-a02">
		<h3>Nordwind Member PIN &amp; API Diagnostics</h3>
		<?php echo $message; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
		<form method="post" action="">
			<?php wp_nonce_field( 'nordwind_save_pin', 'nordwind_pin_nonce' ); ?>
			<label for="nw-pin">4-digit PIN:</label>
			<input type="text" id="nw-pin" name="nordwind_pin" maxlength="4" pattern="\d{4}" required />
			<button type="submit">Save PIN</button>
		</form>
		<p>Stored <code>nordwind_pin</code>: <code><?php echo '' !== $stored ? esc_html( $stored ) : 'none'; ?></code></p>
		<?php if ( wp_owasp_is_fixed( 'A02' ) ) : ?>
			<?php
			// FIX: Read secret from environment variable and redact in UI.
			$env_key = getenv( 'NORDWIND_API_KEY' );
			$status  = ( false !== $env_key && '' !== $env_key ) ? 'configured (redacted)' : 'not set in environment';
			?>
			<p>API Key Status: <code><?php echo esc_html( $status ); ?></code></p>
		<?php else : ?>
			<?php // VULNERABLE: Exposes hardcoded NORDWIND_API_KEY constant in page output. ?>
			<p>Debug API Key: <code><?php echo esc_html( NORDWIND_API_KEY ); ?></code></p>
		<?php endif; ?>
	</div>
	<?php
	return (string) ob_get_clean();
}
