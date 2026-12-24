//! Time a mail-sized Handlebars render: `cargo run --release --example render_bench`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use mailo_template::{Data, Handlebars, Scratch};
use std::time::Instant;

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

fn main() {
    let tpl = Handlebars::parse(TPL).unwrap();
    let data = Data::from_json(DATA).unwrap();
    let mut scratch = Scratch::new();
    let mut out = Vec::new();
    for html in [true, false] {
        let n = 200_000;
        let start = Instant::now();
        for _ in 0..n {
            out.clear();
            tpl.render(&data, html, &mut out, &mut scratch).unwrap();
        }
        let ns = start.elapsed().as_nanos() as f64 / f64::from(n);
        println!("render html={html}: {ns:.0} ns/op, {} bytes", out.len());
    }
}
