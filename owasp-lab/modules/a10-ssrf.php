<?php
/**
 * A10:2021 - Server-Side Request Forgery (SSRF).
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! defined( 'LAB_ALLOWED_HOSTS' ) ) {
	define( 'LAB_ALLOWED_HOSTS', array( 'example.test', 'lab.test' ) );
}

add_shortcode( 'lab_preview', 'lab_a10_preview_shortcode' );

/**
 * Shortcode [lab_preview] fetching a user-supplied ?url= and displaying the response body.
 */
function lab_a10_preview_shortcode(): string {
	$has_url = isset( $_GET['url'] ) && '' !== $_GET['url'];
	$raw_url = $has_url ? (string) wp_unslash( $_GET['url'] ) : '';

	ob_start();
	?>
	<div class="owasp-lab-preview">
		<h3>Link Preview (SSRF Demo)</h3>
		<form method="get" action="">
			<label for="lab-preview-url">URL to preview:</label>
			<input type="text" id="lab-preview-url" name="url" size="45" value="<?php echo esc_attr( $raw_url ); ?>" placeholder="http://internal-meta/" />
			<button type="submit">Fetch Preview</button>
		</form>
	<?php

	if ( $has_url ) {
		if ( lab_secure() ) {
			// FIX: Validate scheme, enforce strict host allow-list, and use wp_safe_remote_get() to block internal/private targets.
			$url    = esc_url_raw( $raw_url, array( 'http', 'https' ) );
			$scheme = strtolower( (string) wp_parse_url( $url, PHP_URL_SCHEME ) );
			$host   = strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) );

			if ( ! in_array( $scheme, array( 'http', 'https' ), true ) || ! in_array( $host, LAB_ALLOWED_HOSTS, true ) ) {
				echo '<p class="lab-error">Blocked (403): host is not in the allow-list.</p>';
			} else {
				$resp = wp_safe_remote_get( $url, array( 'timeout' => 5 ) );
				if ( is_wp_error( $resp ) ) {
					echo '<p class="lab-error">Request failed: ' . esc_html( $resp->get_error_message() ) . '</p>';
				} else {
					echo '<pre class="lab-preview-body">' . esc_html( wp_remote_retrieve_body( $resp ) ) . '</pre>';
				}
			}
		} else {
			// VULNERABLE: Calls wp_remote_get() on the raw user-supplied URL without host allow-listing, allowing SSRF to http://internal-meta/.
			$resp = wp_remote_get( $raw_url, array( 'timeout' => 5 ) );
			if ( is_wp_error( $resp ) ) {
				echo '<p class="lab-error">Fetch error: ' . esc_html( $resp->get_error_message() ) . '</p>';
			} else {
				echo '<pre class="lab-preview-body">' . esc_html( wp_remote_retrieve_body( $resp ) ) . '</pre>';
			}
		}
	}

	echo '</div>';

	return (string) ob_get_clean();
}
