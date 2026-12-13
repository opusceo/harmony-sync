import { IndexA1Probe } from './IndexA1Probe';

@Entry
@Component
struct Index {
  build() {
    Column({ space: 20 }) {
      Text('Harmony Sync Lab').fontSize(24).fontWeight(FontWeight.Bold)
      Text('H011-A1 - index completeness').fontSize(16)
      IndexA1Probe()
    }.width('100%').height('100%').justifyContent(FlexAlign.Center)
  }
}
