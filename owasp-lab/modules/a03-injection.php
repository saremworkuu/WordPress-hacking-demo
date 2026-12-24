<?php
/**
 * A03:2021 - Injection (SQL Injection & Reflected XSS).
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

add_shortcode( 'lab_search', 'lab_a03_search_shortcode' );

/**
 * Render the [lab_search] shortcode searching {prefix}lab_items via ?q=.
 */
function lab_a03_search_shortcode(): string {
	global $wpdb;

	$items_table = $wpdb->prefix . 'lab_items';
	$has_query   = isset( $_GET['q'] ) && '' !== $_GET['q'];

	ob_start();
	?>
	<div class="owasp-lab-search">
		<form method="get" action="">
			<label for="lab-search-q">Search lab items:</label>
			<input type="text" id="lab-search-q" name="q" value="<?php echo $has_query ? esc_attr( wp_unslash( $_GET['q'] ) ) : ''; ?>" />
			<button type="submit">Search</button>
		</form>
	<?php

	if ( $has_query ) {
		if ( lab_secure() ) {
			// FIX: Sanitize input with sanitize_text_field(), parameterize SQL with $wpdb->prepare(%s), and escape output with esc_html().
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
				echo '<p>No items found.</p>';
			}
		} else {
			// VULNERABLE: Unslashed $_GET['q'] is concatenated directly into SQL (allowing UNION into lab_secrets) and echoed unescaped (Reflected XSS).
			$raw_q = wp_unslash( $_GET['q'] );
			$sql   = "SELECT id, name, price FROM {$items_table} WHERE name = '" . $raw_q . "'";

			$wpdb->suppress_errors( false );
			$rows = $wpdb->get_results( $sql );

			echo '<p>Results for ' . $raw_q . '</p>';

			if ( '' !== $wpdb->last_error ) {
				echo '<pre class="lab-sql-error">' . $wpdb->last_error . '</pre>';
			}

			if ( $rows ) {
				echo '<ul>';
				foreach ( $rows as $row ) {
					echo '<li>' . $row->id . ' - ' . $row->name . ' ($' . $row->price . ')</li>';
				}
				echo '</ul>';
			} else {
				echo '<p>No items found.</p>';
			}
		}
	}

	echo '</div>';

	return (string) ob_get_clean();
}
