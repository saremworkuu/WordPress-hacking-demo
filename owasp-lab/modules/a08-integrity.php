<?php
/**
 * A08:2021 - Software and Data Integrity Failures (PHP Object Injection via Cookie).
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Harmless gadget class demonstrating PHP object injection via __destruct().
 * No shell execution or file deletion is performed.
 */
class Lab_Logger {
	/** @var string */
	public $message = 'Lab_Logger invoked';

	/** @var bool */
	public static $triggered = false;

	public function __destruct() {
		self::$triggered = true;
		$clean_msg       = preg_replace( '/[\r\n]+/', ' ', (string) $this->message );
		$log_file        = dirname( __DIR__ ) . '/lab-audit.log';
		$line            = sprintf(
			'[%s] event=lab_logger_destruct message=%s flag=%s',
			gmdate( 'c' ),
			$clean_msg,
			lab_flag( 'a08' )
		);

		file_put_contents( $log_file, $line . PHP_EOL, FILE_APPEND | LOCK_EX );
	}
}

/**
 * Return the HMAC key used to sign/verify lab_prefs in secure mode.
 */
function lab_a08_hmac_key(): string {
	$env = getenv( 'LAB_HMAC_SECRET' );
	if ( false !== $env && '' !== $env ) {
		return $env;
	}
	return wp_salt( 'auth' );
}

/**
 * Read and decode the lab_prefs cookie using the active mode (vulnerable vs secure).
 *
 * @return array<string, mixed>
 */
function lab_a08_read_prefs(): array {
	$defaults = array(
		'theme' => 'light',
		'lang'  => 'en',
	);

	if ( ! isset( $_COOKIE['lab_prefs'] ) || '' === $_COOKIE['lab_prefs'] ) {
		return $defaults;
	}

	$raw_cookie = (string) wp_unslash( $_COOKIE['lab_prefs'] );

	if ( lab_secure() ) {
		// FIX: Verify HMAC-SHA256 signature with hash_equals() and decode data-only JSON instead of unserialize().
		$parts = explode( '.', $raw_cookie, 2 );
		if ( 2 !== count( $parts ) ) {
			return $defaults;
		}

		list( $b64, $sig ) = $parts;
		$expected_sig      = hash_hmac( 'sha256', $b64, lab_a08_hmac_key() );
		if ( ! hash_equals( $expected_sig, $sig ) ) {
			return $defaults;
		}

		$json    = base64_decode( $b64, true );
		$decoded = false !== $json ? json_decode( $json, true ) : null;

		return is_array( $decoded ) ? $decoded : $defaults;
	}

	// VULNERABLE: Calls unserialize() directly on user-controlled base64 cookie data with no signature check or allowed_classes restriction.
	$decoded = @unserialize( (string) base64_decode( $raw_cookie, true ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize

	// Ensure any instantiated object (e.g. Lab_Logger) goes out of scope immediately if not an array.
	if ( ! is_array( $decoded ) ) {
		unset( $decoded );
		return $defaults;
	}

	return $decoded;
}

/**
 * Shortcode [lab_prefs] to view/update preferences stored in the lab_prefs cookie.
 */
add_shortcode( 'lab_prefs', 'lab_a08_prefs_shortcode' );

function lab_a08_prefs_shortcode(): string {
	$message = '';

	if ( isset( $_POST['lab_prefs_submit'] ) ) {
		$new_prefs = array(
			'theme' => isset( $_POST['theme'] ) ? sanitize_key( wp_unslash( $_POST['theme'] ) ) : 'light',
			'lang'  => isset( $_POST['lang'] ) ? sanitize_key( wp_unslash( $_POST['lang'] ) ) : 'en',
		);

		if ( lab_secure() ) {
			// FIX: Encode preferences as JSON and sign with HMAC-SHA256.
			$b64   = base64_encode( (string) wp_json_encode( $new_prefs ) );
			$sig   = hash_hmac( 'sha256', $b64, lab_a08_hmac_key() );
			$value = $b64 . '.' . $sig;
			setcookie(
				'lab_prefs',
				$value,
				array(
					'expires'  => time() + HOUR_IN_SECONDS,
					'path'     => '/',
					'httponly' => true,
					'samesite' => 'Strict',
				)
			);
		} else {
			// VULNERABLE: Stores unsigned base64-encoded PHP serialized array in cookie.
			$value = base64_encode( serialize( $new_prefs ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_serialize
			setcookie( 'lab_prefs', $value, time() + HOUR_IN_SECONDS, '/' );
		}

		$_COOKIE['lab_prefs'] = $value;
		$message              = '<p>Preferences saved to <code>lab_prefs</code> cookie.</p>';
	}

	$prefs = lab_a08_read_prefs();
	// Trigger __destruct() before rendering if a Lab_Logger was nested inside an array.
	if ( is_array( $prefs ) ) {
		foreach ( $prefs as $k => $val ) {
			if ( $val instanceof Lab_Logger ) {
				unset( $prefs[ $k ], $val );
			}
		}
	}

	ob_start();
	?>
	<div class="owasp-lab-prefs">
		<h3>User Preferences (Cookie Integrity Demo)</h3>
		<?php echo $message; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
		<p>Current theme: <code><?php echo esc_html( (string) ( $prefs['theme'] ?? 'light' ) ); ?></code> |
		   Language: <code><?php echo esc_html( (string) ( $prefs['lang'] ?? 'en' ) ); ?></code></p>

		<?php if ( Lab_Logger::$triggered ) : ?>
			<div class="lab-flag">
				<p><strong>Lab_Logger::__destruct() triggered!</strong> Flag: <code><?php echo esc_html( lab_flag( 'a08' ) ); ?></code></p>
			</div>
		<?php endif; ?>

		<form method="post" action="">
			<p>
				<label for="lab-pref-theme">Theme:</label>
				<select id="lab-pref-theme" name="theme">
					<option value="light">light</option>
					<option value="dark">dark</option>
				</select>
			</p>
			<p>
				<label for="lab-pref-lang">Language:</label>
				<select id="lab-pref-lang" name="lang">
					<option value="en">en</option>
					<option value="es">es</option>
				</select>
			</p>
			<button type="submit" name="lab_prefs_submit" value="1">Save Preferences</button>
		</form>
	</div>
	<?php
	return (string) ob_get_clean();
}
