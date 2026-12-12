import LicashCore
import XCTest
@testable import Licash

class OnboardingTest: XCTestCase {
    func test_the_networks_show_once_asked_for_and_never_hide_one_chosen() {
        XCTAssertFalse(networksShown(asked: false, ui: Ui()))
        XCTAssertTrue(networksShown(asked: true, ui: Ui()))
        // A test network chosen stays in sight, so it is never made unseen.
        XCTAssertTrue(networksShown(asked: false, ui: Ui(network: .mutinynet)))
        XCTAssertTrue(networksShown(asked: false, ui: Ui(developer: true)))
    }

    func test_a_wallet_that_cannot_be_opened_says_why_and_how_to_start_over() {
        let said = unopenedWords(reason: "A wallet of an earlier version, left as it is.")
        XCTAssertTrue(said.hasPrefix("A wallet of an earlier version, left as it is. To start over"))
        XCTAssertTrue(said.contains("delete this app"))
        XCTAssertTrue(said.contains("lost"))
    }

    func test_networks_are_named_as_proper_nouns() {
        XCTAssertEqual(
            [Network.bitcoin, .signet, .mutinynet, .regtest].map { named(network: $0) },
            ["Bitcoin", "Signet", "Mutinynet", "Regtest"]
        )
    }

    func test_no_hub_found_for_a_first_one_says_where_to_get_one_on_any_network() {
        XCTAssertEqual(noneFound(none: true), NONE_AVAILABLE)
        // A wallet with a hub already: only "None found".
        XCTAssertNil(noneFound(none: false))
        // Nothing says a network has no hubs: that is for discovery to find.
        XCTAssertFalse(NONE_AVAILABLE.contains("test network"))
    }

    func test_a_hub_is_recommended_on_mutinynet_only() {
        XCTAssertEqual(recommendedHubs(network: .mutinynet).map(\.url), ["https://hub.licash-mutinynet.sgn.space"])
        for network in [Network.bitcoin, .signet, .regtest] {
            XCTAssertTrue(recommendedHubs(network: network).isEmpty)
        }
    }
}
