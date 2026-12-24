<?php
/**
 * A08:2021 - Software and Data Integrity Failures (PHP Object Injection via Cookie).
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Harmless gadget class whose __destruct() appends one line to nordwind-audit.log.
 */
class Nordwind_Logger {
	/** @var string */
	public $message = 'Nordwind_Logger invoked';

	/** @var bool */
	public static $triggered = false;

	public function __destruct() {
		self::$triggered = true;
		$clean_msg       = preg_replace( '/[\r\n]+/', ' ', (string) $this->message );
		$log_file        = dirname( __DIR__ ) . '/nordwind-audit.log';
		$line            = sprintf(
			'[%s] event=nordwind_logger_destruct message=%s flag=FLAG{a08_object_injection}',
			gmdate( 'c' ),
			$clean_msg
		);
		file_put_contents( $log_file, $line . PHP_EOL, FILE_APPEND | LOCK_EX );
	}
}

function wp_owasp_a08_hmac_key(): string {
	$env = getenv( 'NORDWIND_HMAC_SECRET' );
	if ( false !== $env && '' !== $env ) {
		return $env;
	}
	return wp_salt( 'auth' );
}

function wp_owasp_a08_read_prefs(): array {
	$defaults = array(
		'unit' => 'imperial',
		'view' => 'grid',
	);

	if ( ! isset( $_COOKIE['nordwind_prefs'] ) || '' === $_COOKIE['nordwind_prefs'] ) {
		return $defaults;
	}

	$raw = (string) wp_unslash( $_COOKIE['nordwind_prefs'] );

	if ( wp_owasp_is_fixed( 'A08' ) ) {
		// FIX: Verify HMAC-SHA256 signature with hash_equals() and decode JSON instead of unserialize().
		$parts = explode( '.', $raw, 2 );
		if ( 2 !== count( $parts ) ) {
			return $defaults;
		}
		list( $b64, $sig ) = $parts;
		if ( ! hash_equals( hash_hmac( 'sha256', $b64, wp_owasp_a08_hmac_key() ), $sig ) ) {
			return $defaults;
		}
		$json    = base64_decode( $b64, true );
		$decoded = false !== $json ? json_decode( $json, true ) : null;
		return is_array( $decoded ) ? $decoded : $defaults;
	}

	// VULNERABLE: Calls unserialize() directly on untrusted base64 cookie data.
	$decoded = @unserialize( (string) base64_decode( $raw, true ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize
	if ( ! is_array( $decoded ) ) {
		unset( $decoded );
		return $defaults;
	}
	return $decoded;
}

add_shortcode( 'nordwind_prefs', 'wp_owasp_a08_prefs_shortcode' );

function wp_owasp_a08_prefs_shortcode(): string {
	$message = '';

	if ( isset( $_POST['nw_prefs_submit'] ) ) {
		$new_prefs = array(
			'unit' => isset( $_POST['unit'] ) ? sanitize_key( wp_unslash( $_POST['unit'] ) ) : 'imperial',
			'view' => isset( $_POST['view'] ) ? sanitize_key( wp_unslash( $_POST['view'] ) ) : 'grid',
		);

		if ( wp_owasp_is_fixed( 'A08' ) ) {
			// FIX: Store JSON payload signed with HMAC-SHA256.
			$b64   = base64_encode( (string) wp_json_encode( $new_prefs ) );
			$sig   = hash_hmac( 'sha256', $b64, wp_owasp_a08_hmac_key() );
			$value = $b64 . '.' . $sig;
			setcookie( 'nordwind_prefs', $value, array( 'expires' => time() + HOUR_IN_SECONDS, 'path' => '/', 'httponly' => true, 'samesite' => 'Strict' ) );
		} else {
			// VULNERABLE: Stores unsigned base64 PHP serialized array in cookie.
			$value = base64_encode( serialize( $new_prefs ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_serialize
			setcookie( 'nordwind_prefs', $value, time() + HOUR_IN_SECONDS, '/' );
		}

		$_COOKIE['nordwind_prefs'] = $value;
		$message                   = '<p>Preferences saved to <code>nordwind_prefs</code> cookie.</p>';
	}

	$prefs = wp_owasp_a08_read_prefs();
	if ( is_array( $prefs ) ) {
		foreach ( $prefs as $k => $val ) {
			if ( $val instanceof Nordwind_Logger ) {
				unset( $prefs[ $k ], $val );
			}
		}
	}

	ob_start();
	?>
	<div class="wp-owasp-a08">
		<h3>Nordwind Display Preferences</h3>
		<?php echo $message; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
		<p>Units: <code><?php echo esc_html( (string) ( $prefs['unit'] ?? 'imperial' ) ); ?></code> | Layout: <code><?php echo esc_html( (string) ( $prefs['view'] ?? 'grid' ) ); ?></code></p>
		<?php if ( Nordwind_Logger::$triggered ) : ?>
			<p><strong>Nordwind_Logger::__destruct() triggered!</strong> Flag: <code>FLAG{a08_object_injection}</code></p>
		<?php endif; ?>
		<form method="post" action="">
			<select name="unit"><option value="imperial">imperial</option><option value="metric">metric</option></select>
			<select name="view"><option value="grid">grid</option><option value="list">list</option></select>
			<button type="submit" name="nw_prefs_submit" value="1">Save Preferences</button>
		</form>
	</div>
	<?php
	return (string) ob_get_clean();
}
