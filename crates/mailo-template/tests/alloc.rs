//! A warm render allocates nothing.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![allow(unsafe_code)]

use mailo_template::{Data, Handlebars, Scratch};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct Counting;
// Per thread, so that tests running side by side do not count each other.
thread_local!(static ON: Cell<bool> = const { Cell::new(false) });
thread_local!(static ALLOCS: Cell<usize> = const { Cell::new(0) });

fn note() {
    if ON.with(Cell::get) {
        ALLOCS.with(|a| a.set(a.get() + 1));
    }
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        note();
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        note();
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

fn counted(f: impl FnOnce()) -> usize {
    let before = ALLOCS.with(Cell::get);
    ON.with(|c| c.set(true));
    f();
    ON.with(|c| c.set(false));
    ALLOCS.with(Cell::get) - before
}

const TPL: &str = r#"<p>Hi {{first}} ({{name}}),</p>
{{#if items}}<table>
{{#each items as |item i|}}
  <tr class="{{#if @first}}first{{/if}}"><td>{{i}}</td><td>{{item.sku}}</td><td>{{qty}} x {{price}}</td>
  <td>{{#each tags}}{{this}}{{#unless @last}}, {{/unless}}{{else}}-{{/each}}</td>
  <td>{{lookup ../user "name"}} {{@root.user.address.city}} {{#with ../user.address}}{{zip}}{{/with}}</td></tr>
{{/each}}
</table>{{else}}No items.{{/if}}
{{#if (equal first "Ana")}}Welcome back{{/if}} {{#with items}}{{sku}}{{/with}} {{one}} {{strs}}
{{{quote}}} {{quote}} {{total}} {{big}} {{missing.deep}} {{#each user}}{{@key}}={{this}};{{/each}}"#;

const DATA: &str = r#"{"first":"Ana","name":"Tom & Jerry","quote":"<b>'hi'</b>","total":1234.5,"big":1e21,
"items":[{"sku":"A-1","qty":2,"price":9.99,"tags":["new","sale"]},{"sku":"B<2>","qty":1,"price":100,"tags":[]}],
"user":{"name":"Bo","address":{"city":"Jakarta","zip":"10110"}},"one":{"only":"x"},"strs":["a","b"]}"#;

#[test]
fn warm_render_allocates_nothing() {
    let tpl = Handlebars::parse(TPL).unwrap();
    let data = Data::from_json(DATA).unwrap();
    let mut scratch = Scratch::new();
    let mut out = Vec::new();
    for html in [true, false] {
        let warm = counted(|| {
            out.clear();
            tpl.render(&data, html, &mut out, &mut scratch).unwrap();
        });
        assert!(!html || warm > 0, "the counter works");
        let n = counted(|| {
            for _ in 0..100 {
                out.clear();
                tpl.render(&data, html, &mut out, &mut scratch).unwrap();
            }
        });
        assert_eq!(n, 0, "{n} allocations in 100 warm renders");
        assert!(out.len() > 300);
    }
}

#[test]
fn warm_date_formatting_allocates_nothing() {
    use mailo_template::date::format_date;
    let values = [
        Data::from("2026-12-01T09:30:00Z"),
        Data::from("2026-12-01T09:30:00.123+07:00"),
        Data::from("2026-12-01 09:30:00"),
        Data::from(1_764_581_400_i64),
        Data::from(1_764_581_400_123.0),
    ];
    let layouts = ["", "date", "DD/MM/YYYY HH:mm", "MMMM D, YYYY h:mm a ZZZ", "2026-12-01", "Jan 2, 2006"];
    let zones = [None, Some("UTC"), Some("Asia/Jakarta"), Some("America/New_York")];
    let mut out = Vec::with_capacity(4096);
    let run = |out: &mut Vec<u8>| {
        out.clear();
        for v in &values {
            for l in layouts {
                for z in zones {
                    format_date(v, l, z, out).unwrap();
                }
            }
        }
    };
    run(&mut out);
    let n = counted(|| {
        for _ in 0..50 {
            run(&mut out);
        }
    });
    assert_eq!(n, 0, "{n} allocations formatting warm dates");
    assert!(out.len() > 1000);
}
