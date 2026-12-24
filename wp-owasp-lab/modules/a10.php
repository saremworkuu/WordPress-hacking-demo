<?php
/**
 * A10:2021 - Server-Side Request Forgery (SSRF against a second local service).
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! defined( 'NORDWIND_ALLOWED_HOSTS' ) ) {
	define( 'NORDWIND_ALLOWED_HOSTS', array( 'example.test', 'lab.test' ) );
}

add_shortcode( 'nordwind_preview', 'wp_owasp_a10_preview_shortcode' );

/**
 * Shortcode [nordwind_preview] fetching a user-supplied ?url= (demo against e.g. http://127.0.0.1:8081/).
 */
function wp_owasp_a10_preview_shortcode(): string {
	$has_url = isset( $_GET['url'] ) && '' !== $_GET['url'];
	$raw_url = $has_url ? (string) wp_unslash( $_GET['url'] ) : '';

	ob_start();
	?>
	<div class="wp-owasp-a10">
		<h3>Nordwind Gear Link Preview</h3>
		<form method="get" action="">
			<label for="nw-preview-url">URL to preview:</label>
			<input type="text" id="nw-preview-url" name="url" size="45" value="<?php echo esc_attr( $raw_url ); ?>" placeholder="http://127.0.0.1:8081/" />
			<button type="submit">Preview</button>
		</form>
	<?php

	if ( $has_url ) {
		if ( wp_owasp_is_fixed( 'A10' ) ) {
			// FIX: Validate scheme, enforce strict host allow-list, and use wp_safe_remote_get().
			$url    = esc_url_raw( $raw_url, array( 'http', 'https' ) );
			$scheme = strtolower( (string) wp_parse_url( $url, PHP_URL_SCHEME ) );
			$host   = strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) );

			if ( ! in_array( $scheme, array( 'http', 'https' ), true ) || ! in_array( $host, NORDWIND_ALLOWED_HOSTS, true ) ) {
				echo '<p>Blocked (403): host is not in the allow-list.</p>';
			} else {
				$resp = wp_safe_remote_get( $url, array( 'timeout' => 5 ) );
				if ( is_wp_error( $resp ) ) {
					echo '<p>Request failed: ' . esc_html( $resp->get_error_message() ) . '</p>';
				} else {
					echo '<pre>' . esc_html( wp_remote_retrieve_body( $resp ) ) . '</pre>';
				}
			}
		} else {
			// VULNERABLE: Calls wp_remote_get() on the raw user-supplied URL without allow-list checks.
			$resp = wp_remote_get( $raw_url, array( 'timeout' => 5 ) );
			if ( is_wp_error( $resp ) ) {
				echo '<p>Fetch error: ' . esc_html( $resp->get_error_message() ) . '</p>';
			} else {
				echo '<pre>' . esc_html( wp_remote_retrieve_body( $resp ) ) . '</pre>';
			}
		}
	}

	echo '</div>';
	return (string) ob_get_clean();
}
