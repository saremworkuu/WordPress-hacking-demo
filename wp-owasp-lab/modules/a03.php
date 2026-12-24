<?php
/**
 * A03:2021 - Injection (SQL Injection & Reflected XSS on Nordwind Search).
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

add_shortcode( 'nordwind_search', 'wp_owasp_a03_search_shortcode' );

/**
 * Shortcode [nordwind_search] searching Nordwind gear items via ?q=.
 */
function wp_owasp_a03_search_shortcode(): string {
	global $wpdb;

	$items_table = $wpdb->prefix . 'lab_items';
	$has_query   = isset( $_GET['q'] ) && '' !== $_GET['q'];

	ob_start();
	?>
	<div class="wp-owasp-a03">
		<h3>Search Nordwind Gear Catalog</h3>
		<form method="get" action="">
			<label for="nw-search-q">Gear name:</label>
			<input type="text" id="nw-search-q" name="q" value="<?php echo $has_query ? esc_attr( wp_unslash( $_GET['q'] ) ) : ''; ?>" />
			<button type="submit">Search</button>
		</form>
	<?php

	if ( $has_query ) {
		if ( wp_owasp_is_fixed( 'A03' ) ) {
			// FIX: Sanitize input, parameterize SQL with $wpdb->prepare(%s), and escape output with esc_html().
			$q    = sanitize_text_field( wp_unslash( $_GET['q'] ) );
			$rows = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT id, name, price FROM {$items_table} WHERE name = %s",
					$q
				)
			);

			echo '<p>Results for ' . esc_html( $q ) . '</p>';

			if ( $rows ) {
				echo '<ul>';
				foreach ( $rows as $row ) {
					echo '<li>' . esc_html( (string) $row->id ) . ' - ' . esc_html( (string) $row->name ) . ' ($' . esc_html( (string) $row->price ) . ')</li>';
				}
				echo '</ul>';
			} else {
				echo '<p>No matching gear found.</p>';
			}
		} else {
			// VULNERABLE: Concatenates unslashed $_GET['q'] directly into SQL (allowing UNION against wp_lab_secrets) and echoes unescaped HTML (Reflected XSS).
			$raw_q = wp_unslash( $_GET['q'] );
			$sql   = "SELECT id, name, price FROM {$items_table} WHERE name = '" . $raw_q . "'";

			$wpdb->suppress_errors( false );
			$rows = $wpdb->get_results( $sql );

			echo '<p>Results for ' . $raw_q . '</p>';

			if ( '' !== $wpdb->last_error ) {
				echo '<pre>' . $wpdb->last_error . '</pre>';
			}

			if ( $rows ) {
				echo '<ul>';
				foreach ( $rows as $row ) {
					echo '<li>' . $row->id . ' - ' . $row->name . ' ($' . $row->price . ')</li>';
				}
				echo '</ul>';
			} else {
				echo '<p>No matching gear found.</p>';
			}
		}
	}

	echo '</div>';

	return (string) ob_get_clean();
}
